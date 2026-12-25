using System.Runtime.InteropServices;
using Disarm;
using Disarm.InternalDisassembly;

namespace Il2CppInterop.Common.XrefScans;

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
}
