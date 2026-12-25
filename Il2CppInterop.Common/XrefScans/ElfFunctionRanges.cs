using System.Runtime.InteropServices;
using Microsoft.Extensions.Logging;

namespace Il2CppInterop.Common.XrefScans;

// Function bounds of the ELF64 images in memory, read from the table that .eh_frame_hdr indexes.
public static unsafe class ElfFunctionRanges
{
    private const uint PtLoad = 1;
    private const uint PtGnuEhFrame = 0x6474e550;

    private sealed class Image
    {
        public ulong Start;
        public ulong End;
        public ulong[] FunctionStarts = Array.Empty<ulong>();
        public ulong[] FunctionEnds = Array.Empty<ulong>();
    }

    private static readonly List<Image> s_Images = new();
    private static readonly HashSet<ulong> s_UnreadableBases = new();
    private static readonly object s_Lock = new();

    // Adds an image the dynamic linker didn't load, such as a binary read from a file.
    // Its segments must sit at their link addresses relative to baseAddress.
    public static void RegisterImage(IntPtr baseAddress)
    {
        lock (s_Lock)
        {
            var image = ReadImage((ulong)baseAddress);
            if (image != null)
                s_Images.Add(image);
        }
    }

    public static bool TryGetFunction(IntPtr address, out IntPtr start, out IntPtr end)
    {
        start = end = IntPtr.Zero;
        var image = FindImage((ulong)address);
        if (image == null)
            return false;

        var index = Array.BinarySearch(image.FunctionStarts, (ulong)address);
        if (index < 0)
            index = ~index - 1;
        if (index < 0 || (ulong)address >= image.FunctionEnds[index])
            return false;

        start = (IntPtr)(long)image.FunctionStarts[index];
        end = (IntPtr)(long)image.FunctionEnds[index];
        return true;
    }

    private static Image? FindImage(ulong address)
    {
        lock (s_Lock)
        {
            foreach (var image in s_Images)
                if (address >= image.Start && address < image.End)
                    return image;

            var baseAddress = ModuleBase(address);
            if (baseAddress == 0 || s_UnreadableBases.Contains(baseAddress))
                return null;

            var read = ReadImage(baseAddress);
            if (read == null)
            {
                s_UnreadableBases.Add(baseAddress);
                return null;
            }

            s_Images.Add(read);
            return address >= read.Start && address < read.End ? read : null;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DlInfo
    {
        public IntPtr FileName;
        public IntPtr FileBase;
        public IntPtr SymbolName;
        public IntPtr SymbolAddress;
    }

    [DllImport("libdl", EntryPoint = "dladdr")]
    private static extern int DlAddr(IntPtr address, out DlInfo info);

    private static ulong ModuleBase(ulong address)
    {
        try
        {
            return DlAddr((IntPtr)(long)address, out var info) != 0 ? (ulong)(long)info.FileBase : 0;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            Logger.Instance.LogWarning("dladdr is unavailable, so function bounds are known only for registered images: {Error}", ex.Message);
            return 0;
        }
    }

    private static Image? ReadImage(ulong baseAddress)
    {
        var header = (byte*)baseAddress;
        if (header[0] != 0x7f || header[1] != (byte)'E' || header[2] != (byte)'L' || header[3] != (byte)'F' || header[4] != 2)
        {
            Logger.Instance.LogWarning("No ELF64 header at 0x{Address}, so its functions have no known bounds", baseAddress.ToString("X"));
            return null;
        }

        var programHeaders = header + *(ulong*)(header + 0x20);
        var entrySize = *(ushort*)(header + 0x36);
        var count = *(ushort*)(header + 0x38);

        ulong lowest = ulong.MaxValue, highest = 0, ehFrameHeader = 0;
        for (var i = 0; i < count; i++)
        {
            var entry = programHeaders + i * entrySize;
            var type = *(uint*)entry;
            var vaddr = *(ulong*)(entry + 16);
            var memorySize = *(ulong*)(entry + 40);
            if (type == PtLoad)
            {
                lowest = Math.Min(lowest, vaddr);
                highest = Math.Max(highest, vaddr + memorySize);
            }
            else if (type == PtGnuEhFrame)
            {
                ehFrameHeader = vaddr;
            }
        }

        if (lowest == ulong.MaxValue || ehFrameHeader == 0)
        {
            Logger.Instance.LogWarning("The ELF image at 0x{Address} has no .eh_frame_hdr, so its functions have no known bounds", baseAddress.ToString("X"));
            return null;
        }

        var bias = baseAddress - lowest;
        try
        {
            var (starts, ends) = ReadFunctionTable(bias + ehFrameHeader);
            Logger.Instance.LogTrace("Read {Count} function bounds from the ELF image at 0x{Address}", starts.Length, baseAddress.ToString("X"));
            return new Image { Start = bias + lowest, End = bias + highest, FunctionStarts = starts, FunctionEnds = ends };
        }
        catch (NotSupportedException ex)
        {
            Logger.Instance.LogWarning("Could not read .eh_frame_hdr of the ELF image at 0x{Address}: {Error}", baseAddress.ToString("X"), ex.Message);
            return null;
        }
    }

    private static (ulong[] Starts, ulong[] Ends) ReadFunctionTable(ulong header)
    {
        var p = (byte*)header;
        if (p[0] != 1)
            throw new NotSupportedException($".eh_frame_hdr version {p[0]}");

        var frameEncoding = p[1];
        var countEncoding = p[2];
        var tableEncoding = p[3];
        var cursor = header + 4;
        ReadEncoded(ref cursor, frameEncoding, header);
        var count = ReadEncoded(ref cursor, countEncoding, header);

        var starts = new ulong[count];
        var ends = new ulong[count];
        var pointerEncodings = new Dictionary<ulong, byte>();
        for (ulong i = 0; i < count; i++)
        {
            starts[i] = ReadEncoded(ref cursor, tableEncoding, header);
            var fde = ReadEncoded(ref cursor, tableEncoding, header);
            ends[i] = starts[i] + FunctionLength(fde, pointerEncodings);
        }

        return (starts, ends);
    }

    // The FDE's pc_range: encoded like its pc_begin, but never relative.
    private static ulong FunctionLength(ulong fde, Dictionary<ulong, byte> pointerEncodings)
    {
        var lengthField = *(uint*)fde;
        var cieField = lengthField == 0xffffffff ? fde + 12 : fde + 4;
        var cie = cieField - (lengthField == 0xffffffff ? *(ulong*)cieField : *(uint*)cieField);
        var pcBegin = cieField + (lengthField == 0xffffffff ? 8UL : 4UL);

        if (!pointerEncodings.TryGetValue(cie, out var encoding))
            pointerEncodings[cie] = encoding = CiePointerEncoding(cie);

        var cursor = pcBegin;
        ReadEncoded(ref cursor, encoding, 0);
        return ReadEncoded(ref cursor, (byte)(encoding & 0x0f), 0);
    }

    // The 'R' entry of the CIE's augmentation data, which says how its FDEs encode addresses.
    private static byte CiePointerEncoding(ulong cie)
    {
        var lengthField = *(uint*)cie;
        var cursor = cie + (lengthField == 0xffffffff ? 20UL : 8UL);
        var version = *(byte*)cursor++;

        var augmentation = new List<char>();
        while (*(byte*)cursor != 0)
            augmentation.Add((char)*(byte*)cursor++);
        cursor++;

        if (augmentation.Count >= 2 && augmentation[0] == 'e' && augmentation[1] == 'h')
            cursor += (ulong)IntPtr.Size;
        ReadUleb(ref cursor);
        ReadSleb(ref cursor);
        if (version == 1)
            cursor++;
        else
            ReadUleb(ref cursor);

        if (augmentation.Count == 0 || augmentation[0] != 'z')
            return 0;

        ReadUleb(ref cursor);
        foreach (var letter in augmentation.Skip(1))
        {
            switch (letter)
            {
                case 'R':
                    return *(byte*)cursor;
                case 'P':
                    var personalityEncoding = *(byte*)cursor++;
                    ReadEncoded(ref cursor, personalityEncoding, 0);
                    break;
                case 'L':
                    cursor++;
                    break;
            }
        }

        return 0;
    }

    private static ulong ReadEncoded(ref ulong cursor, byte encoding, ulong dataBase)
    {
        if (encoding == 0xff)
            throw new NotSupportedException("an omitted value");

        var field = cursor;
        ulong value;
        switch (encoding & 0x0f)
        {
            case 0x00:
                value = *(ulong*)cursor; cursor += 8; break;
            case 0x01:
                value = ReadUleb(ref cursor); break;
            case 0x02:
                value = *(ushort*)cursor; cursor += 2; break;
            case 0x03:
                value = *(uint*)cursor; cursor += 4; break;
            case 0x04:
                value = *(ulong*)cursor; cursor += 8; break;
            case 0x09:
                value = (ulong)ReadSleb(ref cursor); break;
            case 0x0a:
                value = (ulong)*(short*)cursor; cursor += 2; break;
            case 0x0b:
                value = (ulong)*(int*)cursor; cursor += 4; break;
            case 0x0c:
                value = *(ulong*)cursor; cursor += 8; break;
            default:
                throw new NotSupportedException($"pointer encoding 0x{encoding:X2}");
        }

        switch (encoding & 0x70)
        {
            case 0x00:
                return value;
            case 0x10:
                return field + value;
            case 0x30:
                return dataBase + value;
            default:
                throw new NotSupportedException($"pointer encoding 0x{encoding:X2}");
        }
    }

    private static ulong ReadUleb(ref ulong cursor)
    {
        ulong result = 0;
        var shift = 0;
        byte b;
        do
        {
            b = *(byte*)cursor++;
            result |= (ulong)(b & 0x7f) << shift;
            shift += 7;
        } while ((b & 0x80) != 0);
        return result;
    }

    private static long ReadSleb(ref ulong cursor)
    {
        long result = 0;
        var shift = 0;
        byte b;
        do
        {
            b = *(byte*)cursor++;
            result |= (long)(b & 0x7f) << shift;
            shift += 7;
        } while ((b & 0x80) != 0);
        if (shift < 64 && (b & 0x40) != 0)
            result |= -1L << shift;
        return result;
    }
}
