using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using Il2CppInterop.Common;
using Il2CppInterop.Common.XrefScans;
using Il2CppInterop.Runtime.Runtime;
using Il2CppInterop.Runtime.Startup;
using Microsoft.Extensions.Logging;

namespace Il2CppInterop.Runtime.Injection.Hooks
{
    internal unsafe class MetadataCache_GetTypeInfoFromTypeDefinitionIndex_Hook :
        Hook<MetadataCache_GetTypeInfoFromTypeDefinitionIndex_Hook.MethodDelegate>
    {
        public override string TargetMethodName => "MetadataCache::GetTypeInfoFromTypeDefinitionIndex";
        public override MethodDelegate GetDetour() => Hook;

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        internal delegate Il2CppClass* MethodDelegate(int index);

        private Il2CppClass* Hook(int index)
        {
            if (InjectorHelpers.s_InjectedClasses.TryGetValue(index, out IntPtr classPtr))
                return (Il2CppClass*)classPtr;

            return Original(index);
        }

        private IntPtr FindGetTypeInfoFromTypeDefinitionIndex(bool forceICallMethod = false)
        {
            IntPtr getTypeInfoFromTypeDefinitionIndex = IntPtr.Zero;

            // il2cpp_image_get_class is added in 2018.3.0f1
            if (Il2CppInteropRuntime.Instance.UnityVersion.LessThan(2018, 3, 0) || forceICallMethod)
            {
                // TODO: likely another bad idea
                // for some reason this doesn't exist in my test app so it just skips it if it cant be found with the non-icall method
                // the unstripped version also doesnt have it though, i assume the other method works or something?
                return IntPtr.Zero;

                // (Kasuromi): RuntimeHelpers.InitializeArray calls an il2cpp icall, proxy function does some magic before it invokes it
                // https://github.com/Unity-Technologies/mono/blob/unity-2018.2/mcs/class/corlib/System.Runtime.CompilerServices/RuntimeHelpers.cs#L53-L54
                IntPtr runtimeHelpersInitializeArray = InjectorHelpers.GetIl2CppMethodPointer(
                    typeof(Il2CppSystem.Runtime.CompilerServices.RuntimeHelpers)
                        .GetMethod("InitializeArray", new Type[] { typeof(Il2CppSystem.Array), typeof(IntPtr) })
                );
                Logger.Instance.LogTrace("Il2CppSystem.Runtime.CompilerServices.RuntimeHelpers::InitializeArray: 0x{RuntimeHelpersInitializeArrayAddress}", runtimeHelpersInitializeArray.ToInt64().ToString("X2"));

                var runtimeHelpersInitializeArrayICall = XrefScannerLowLevel.JumpTargets(runtimeHelpersInitializeArray).Last();
                if (XrefScannerLowLevel.JumpTargets(runtimeHelpersInitializeArrayICall).Count() == 1)
                {
                    // is a thunk function
                    Logger.Instance.LogTrace("RuntimeHelpers::thunk_InitializeArray: 0x{RuntimeHelpersInitializeArrayICallAddress}", runtimeHelpersInitializeArrayICall.ToInt64().ToString("X2"));
                    runtimeHelpersInitializeArrayICall = XrefScannerLowLevel.JumpTargets(runtimeHelpersInitializeArrayICall).Single();
                }

                Logger.Instance.LogTrace("RuntimeHelpers::InitializeArray: 0x{RuntimeHelpersInitializeArrayICallAddress}", runtimeHelpersInitializeArrayICall.ToInt64().ToString("X2"));

                var typeGetUnderlyingType = XrefScannerLowLevel.JumpTargets(runtimeHelpersInitializeArrayICall).ElementAt(1);
                Logger.Instance.LogTrace("Type::GetUnderlyingType: 0x{TypeGetUnderlyingTypeAddress}", typeGetUnderlyingType.ToInt64().ToString("X2"));

                getTypeInfoFromTypeDefinitionIndex = XrefScannerLowLevel.JumpTargets(typeGetUnderlyingType).First();
            }
            else
            {
                if (XrefScanner.CodeArchitecture == Architecture.Arm64)
                    return FindArm64GetTypeInfoFromTypeDefinitionIndex();

                var imageGetClassAPI = InjectorHelpers.GetIl2CppExport(nameof(IL2CPP.il2cpp_image_get_class));
                Logger.Instance.LogTrace("il2cpp_image_get_class: 0x{ImageGetClassApiAddress}", imageGetClassAPI.ToInt64().ToString("X2"));

                var imageGetType = XrefScannerLowLevel.JumpTargets(imageGetClassAPI).First();
                Logger.Instance.LogTrace("Image::GetType: 0x{ImageGetTypeAddress}", imageGetType.ToInt64().ToString("X2"));

                var imageGetTypeXrefs = XrefScannerLowLevel.JumpTargets(imageGetType).ToArray();

                if (imageGetTypeXrefs.Length == 0)
                {
                    // (Kasuromi): Image::GetType appears to be inlined in il2cpp_image_get_class on some occasions,
                    // if the unconditional xrefs are 0 then we are in the correct method (seen on unity 2019.3.15)
                    getTypeInfoFromTypeDefinitionIndex = imageGetType;
                }
                else getTypeInfoFromTypeDefinitionIndex = imageGetTypeXrefs[0];

                if ((getTypeInfoFromTypeDefinitionIndex.ToInt64() & 0xF) != 0)
                {
                    Logger.Instance.LogTrace("Image::GetType xref wasn't aligned, attempting to resolve from icall");
                    return FindGetTypeInfoFromTypeDefinitionIndex(true);
                }

                if (imageGetTypeXrefs.Count() > 1 && UnityVersionHandler.IsMetadataV29OrHigher)
                {
                    // (Kasuromi): metadata v29 introduces handles and adds extra calls, a check for unity versions might be necessary in the future

                    Logger.Instance.LogTrace($"imageGetTypeXrefs.Length: {imageGetTypeXrefs.Length}");

                    // If the game is built as IL2CPP Master, GetAssemblyTypeHandle is inlined, xrefs length is 3 and it's the first function call,
                    // if not, it's the last call.
                    var getTypeInfoFromHandle = imageGetTypeXrefs.Length == 2 ? imageGetTypeXrefs.Last() : imageGetTypeXrefs.First();

                    Logger.Instance.LogTrace($"getTypeInfoFromHandle: {getTypeInfoFromHandle:X2}");

                    var getTypeInfoFromHandleXrefs = XrefScannerLowLevel.JumpTargets(getTypeInfoFromHandle).ToArray();

                    // If getTypeInfoFromHandle xrefs is not a single call, it's the function we want, if not, we keep xrefing until we find it
                    if (getTypeInfoFromHandleXrefs.Length != 1)
                    {
                        getTypeInfoFromTypeDefinitionIndex = getTypeInfoFromHandle;
                        Logger.Instance.LogTrace($"Xrefs length was not 1, getTypeInfoFromTypeDefinitionIndex: {getTypeInfoFromTypeDefinitionIndex:X2}");
                    }
                    else
                    {
                        // Two calls, second one (GetIndexForTypeDefinitionInternal) is inlined
                        getTypeInfoFromTypeDefinitionIndex = getTypeInfoFromHandleXrefs.Single();

                        // Xref scanner is sometimes confused about getTypeInfoFromHandle so we walk all the thunks until we hit the big method we need
                        while (XrefScannerLowLevel.JumpTargets(getTypeInfoFromTypeDefinitionIndex).ToArray().Length == 1)
                        {
                            var newTarget = XrefScannerLowLevel.JumpTargets(getTypeInfoFromTypeDefinitionIndex).Single();
                            if (newTarget == getTypeInfoFromTypeDefinitionIndex)
                                break;
                            getTypeInfoFromTypeDefinitionIndex = newTarget;
                        }

                        // On ELF builds (GCC), GetTypeInfoFromHandle stays a function of its own: it turns the handle
                        // into an index and tail-jumps to GetTypeInfoFromTypeDefinitionIndex, once from each of its two
                        // division paths (64-bit and 32-bit). Image::GetType then has that single callee, so it is what
                        // was picked, and the detour got a handle where it expects an index. Follow such a relay, a
                        // function whose jumps all go to one target, to that target. MSVC builds emit a single jump
                        // and are left as they were.
                        while (getTypeInfoFromTypeDefinitionIndex != IntPtr.Zero)
                        {
                            var targets = XrefScannerLowLevel.JumpTargets(getTypeInfoFromTypeDefinitionIndex).ToArray();
                            if (targets.Length < 2 || targets.Distinct().Count() != 1) break;
                            var newTarget = targets.FirstOrDefault(x => x != IntPtr.Zero && x != getTypeInfoFromTypeDefinitionIndex);
                            if (newTarget == IntPtr.Zero)
                                break;
                            Logger.Instance.LogTrace("0x{From} only relays to 0x{To}, following it",
                                getTypeInfoFromTypeDefinitionIndex.ToInt64().ToString("X2"), newTarget.ToInt64().ToString("X2"));
                            getTypeInfoFromTypeDefinitionIndex = newTarget;
                        }
                    }
                }
            }

            return getTypeInfoFromTypeDefinitionIndex;
        }

        // MetadataCache::GetTypeInfoFromTypeDefinitionIndex starts by comparing its index with -1.
        // Inlining changes how far it is from il2cpp_image_get_class, so the functions that export reaches are searched, nearest first.
        private static IntPtr FindArm64GetTypeInfoFromTypeDefinitionIndex()
        {
            var export = InjectorHelpers.GetIl2CppExport(nameof(IL2CPP.il2cpp_image_get_class));
            Logger.Instance.LogTrace("il2cpp_image_get_class: 0x{Address}", export.ToInt64().ToString("X2"));

            var seen = new HashSet<IntPtr> { export };
            var level = Successors(export, seen);
            for (var step = 1; step <= 4 && level.Count > 0; step++)
            {
                var matches = level.Where(Arm64Code.StartsWithIndexCheck).ToList();
                if (matches.Count == 1)
                    return matches[0];
                if (matches.Count > 1)
                {
                    Logger.Instance.LogWarning("{Count} functions {Step} steps from il2cpp_image_get_class compare their index with -1: {Functions}",
                        matches.Count, step, string.Join(", ", matches.Select(m => "0x" + m.ToInt64().ToString("X2"))));
                    return IntPtr.Zero;
                }
                level = level.SelectMany(function => Successors(function, seen)).ToList();
            }

            Logger.Instance.LogWarning("No function within four steps of il2cpp_image_get_class compares its index with -1");
            return IntPtr.Zero;
        }

        private static List<IntPtr> Successors(IntPtr function, HashSet<IntPtr> seen)
        {
            var (tailJumps, calls) = Arm64Code.Branches(function);
            var result = new List<IntPtr>();
            foreach (var target in tailJumps.Concat(calls))
            {
                var resolved = Arm64Code.FollowThunks(target);
                if (seen.Add(resolved))
                    result.Add(resolved);
            }
            return result;
        }

        public override IntPtr FindTargetMethod()
        {
            return FindGetTypeInfoFromTypeDefinitionIndex();
        }
    }
}
