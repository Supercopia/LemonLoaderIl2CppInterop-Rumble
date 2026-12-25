using System.Runtime.InteropServices;
using Disarm;
using Disarm.InternalDisassembly;

namespace Il2CppInterop.Common.XrefScans;

// Disarm names register 31 X31 for both the stack pointer and the zero register, so checks that need the difference read the instruction's bits.
internal static class Arm64Code
{
    internal static bool IsReturn(Arm64Instruction instruction) =>
        instruction.Mnemonic is Arm64Mnemonic.RET or Arm64Mnemonic.RETAA or Arm64Mnemonic.RETAB;

    internal static bool IsFlowControl(Arm64Instruction instruction) =>
        IsReturn(instruction) ||
        instruction.MnemonicCategory is Arm64MnemonicCategory.Branch or Arm64MnemonicCategory.ConditionalBranch ||
        instruction.Mnemonic is Arm64Mnemonic.BR or Arm64Mnemonic.BLR or Arm64Mnemonic.BRAA or Arm64Mnemonic.BRAAZ or
            Arm64Mnemonic.BLRAA or Arm64Mnemonic.BLRAAZ or Arm64Mnemonic.ERET or Arm64Mnemonic.ERETAA or Arm64Mnemonic.ERETAB;

    internal static bool TryGetDirectBranch(Arm64Instruction instruction, out IntPtr target, out bool isCall)
    {
        target = IntPtr.Zero;
        isCall = instruction.Mnemonic == Arm64Mnemonic.BL;
        if (instruction.Mnemonic is not (Arm64Mnemonic.B or Arm64Mnemonic.BL) ||
            instruction.MnemonicConditionCode != Arm64ConditionCode.NONE ||
            instruction.FinalOpConditionCode != Arm64ConditionCode.NONE ||
            instruction.Op0Kind != Arm64OperandKind.ImmediatePcRelative)
            return false;

        target = (IntPtr)((long)instruction.Address + instruction.Op0Imm);
        return true;
    }

    internal static int RegisterIndex(Arm64Register register)
    {
        if (register >= Arm64Register.W0 && register <= Arm64Register.W31)
            return register - Arm64Register.W0;
        if (register >= Arm64Register.X0 && register <= Arm64Register.X31)
            return register - Arm64Register.X0;
        return -1;
    }

    internal static IEnumerable<Arm64Instruction> Instructions(IntPtr functionStart, IntPtr functionEnd) =>
        XrefScanner.DecoderForAddress(functionStart, (int)((long)functionEnd - (long)functionStart));

    internal static bool IsThunk(IntPtr function, out IntPtr target)
    {
        target = IntPtr.Zero;
        if (!ElfFunctionRanges.TryGetFunction(function, out var start, out var end))
            return false;

        foreach (var instruction in Instructions(function, end))
        {
            if (!IsFlowControl(instruction))
                continue;
            if (TryGetDirectBranch(instruction, out var branch, out var isCall) && !isCall && !Inside(branch, start, end))
            {
                target = branch;
                return true;
            }
            return false;
        }
        return false;
    }

    internal static IntPtr FollowThunks(IntPtr function)
    {
        for (var hop = 0; hop < 8 && IsThunk(function, out var target); hop++)
            function = target;
        return function;
    }

    internal static (List<IntPtr> TailJumps, List<IntPtr> Calls) Branches(IntPtr function)
    {
        var tailJumps = new List<IntPtr>();
        var calls = new List<IntPtr>();
        if (!ElfFunctionRanges.TryGetFunction(function, out var start, out var end))
            return (tailJumps, calls);

        foreach (var instruction in Instructions(start, end))
        {
            if (TryGetDirectBranch(instruction, out var target, out var isCall) && !Inside(target, start, end))
                (isCall ? calls : tailJumps).Add(target);
        }
        return (tailJumps, calls);
    }

    internal static List<IntPtr> CallsWithStackAddressIn(IntPtr function, int register)
    {
        var targets = new List<IntPtr>();
        if (!ElfFunctionRanges.TryGetFunction(function, out var start, out var end))
            return targets;

        var stackAddresses = new HashSet<int>();
        foreach (var instruction in Instructions(start, end))
        {
            if (IsFlowControl(instruction))
            {
                if (TryGetDirectBranch(instruction, out var target, out var isCall) && isCall && stackAddresses.Contains(register))
                    targets.Add(target);
                stackAddresses.Clear();
                continue;
            }

            var bits = ReadInstruction(instruction);

            // ADD or SUB (immediate): register 31 is SP here.
            if ((bits & 0xBF800000) == 0x91000000)
            {
                var destination = (int)(bits & 0x1f);
                var source = (int)((bits >> 5) & 0x1f);
                if (source == 31 || source == 29 || stackAddresses.Contains(source))
                    stackAddresses.Add(destination);
                else
                    stackAddresses.Remove(destination);
                continue;
            }

            // MOV (register): register 31 is the zero register here.
            if ((bits & 0xFFE0FFE0) == 0xAA0003E0)
            {
                var destination = (int)(bits & 0x1f);
                var source = (int)((bits >> 16) & 0x1f);
                if (source == 29 || stackAddresses.Contains(source))
                    stackAddresses.Add(destination);
                else
                    stackAddresses.Remove(destination);
                continue;
            }

            foreach (var written in WrittenRegisters(instruction))
                stackAddresses.Remove(written);
        }
        return targets;
    }

    // Whether the function compares its first argument with -1 before it calls, jumps out or returns.
    internal static bool StartsWithIndexCheck(IntPtr function)
    {
        if (!ElfFunctionRanges.TryGetFunction(function, out var start, out var end) || start != function)
            return false;

        var minusOne = new HashSet<int>();
        var incremented = new HashSet<int>();
        foreach (var instruction in Instructions(start, end))
        {
            var bits = ReadInstruction(instruction);

            // CBZ or CBNZ on W0 + 1.
            if ((bits & 0xFE000000) == 0x34000000 && incremented.Contains((int)(bits & 0x1f)))
                return true;

            if (IsFlowControl(instruction))
            {
                if (IsReturn(instruction) || TryGetDirectBranch(instruction, out var target, out _) && !Inside(target, start, end) ||
                    instruction.Mnemonic is Arm64Mnemonic.BR or Arm64Mnemonic.BLR)
                    return false;
                continue;
            }

            // CMN W0, #1, or ADDS of W0 + 1 into any register.
            if ((bits & 0xFFFFFFE0) == 0x31000400)
                return true;

            // CMP W0 against a register holding -1.
            if ((bits & 0xFFE0FFE0) == 0x6B000000 && minusOne.Contains((int)((bits >> 16) & 0x1f)))
                return true;

            // ADD of W0 + 1 into another register.
            if ((bits & 0xFFFFFFE0) == 0x11000400 && (bits & 0x1f) != 0)
            {
                incremented.Add((int)(bits & 0x1f));
                continue;
            }

            // MOVN #0: the register holds -1.
            if ((bits & 0x7FFFFFE0) == 0x12800000)
            {
                minusOne.Add((int)(bits & 0x1f));
                continue;
            }

            foreach (var written in WrittenRegisters(instruction))
            {
                if (written == 0)
                    return false;
                minusOne.Remove(written);
                incremented.Remove(written);
            }
        }
        return false;
    }

    // Overestimated, so a lookup fails rather than matching the wrong function.
    private static IEnumerable<int> WrittenRegisters(Arm64Instruction instruction)
    {
        var name = instruction.Mnemonic.ToString();
        if (name.StartsWith("ST") && !name.Contains("XR"))
            yield break;

        if (instruction.Op0Kind == Arm64OperandKind.Register)
        {
            var index = RegisterIndex(instruction.Op0Reg);
            if (index is >= 0 and < 31)
                yield return index;
        }

        if (name.StartsWith("LDP") || name.StartsWith("LDNP") || name.StartsWith("LDXP") || name.StartsWith("LDAXP"))
        {
            var index = RegisterIndex(instruction.Op1Reg);
            if (index is >= 0 and < 31)
                yield return index;
        }

        if (instruction.MemIndexMode is Arm64MemoryIndexMode.PreIndex or Arm64MemoryIndexMode.PostIndex)
        {
            var index = RegisterIndex(instruction.MemBase);
            if (index is >= 0 and < 31)
                yield return index;
        }
    }

    private static unsafe uint ReadInstruction(Arm64Instruction instruction) => *(uint*)(long)instruction.Address;

    private static bool Inside(IntPtr address, IntPtr start, IntPtr end) =>
        (long)address >= (long)start && (long)address < (long)end;
}
