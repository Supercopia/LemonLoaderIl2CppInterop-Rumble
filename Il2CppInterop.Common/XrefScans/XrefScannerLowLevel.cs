using Microsoft.Extensions.Logging;

namespace Il2CppInterop.Common.XrefScans;

public static class XrefScannerLowLevel
{
    public static IEnumerable<IntPtr> JumpTargets(IntPtr codeStart, bool ignoreRetn = false, int instructions = 250)
    {
        if (!ElfFunctionRanges.TryGetFunction(codeStart, out var functionStart, out var functionEnd))
        {
            Logger.Instance.LogWarning("No function bounds are known for 0x{Address}, so it has no jump targets", codeStart.ToInt64().ToString("X"));
            yield break;
        }

        var length = Math.Min((long)functionEnd - (long)codeStart, instructions * 4L);
        var firstFlowControl = true;
        foreach (var instruction in XrefScanner.DecoderForAddress(codeStart, (int)length))
        {
            if (Arm64Code.IsReturn(instruction))
            {
                if (!ignoreRetn)
                    yield break;
                firstFlowControl = false;
                continue;
            }

            if (!Arm64Code.IsFlowControl(instruction))
                continue;

            if (Arm64Code.TryGetDirectBranch(instruction, out var target, out var isCall) &&
                ((long)target < (long)functionStart || (long)target >= (long)functionEnd))
            {
                yield return target;
                // A function that starts by jumping out is a thunk, so only its target is returned.
                if (firstFlowControl && !isCall)
                    yield break;
            }

            firstFlowControl = false;
        }
    }
}
