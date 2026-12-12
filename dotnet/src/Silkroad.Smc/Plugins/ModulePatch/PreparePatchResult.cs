using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.ModulePatch
{
    /// <summary>The decoded 0xB104 prepare patch result.</summary>
    public sealed class PreparePatchResult
    {
        internal PreparePatchResult(byte result, byte errorCode, IReadOnlyList<ModuleVersionRecord> versions, IReadOnlyList<PatchFileRecord> files)
        {
            Result = result;
            ErrorCode = errorCode;
            Versions = versions;
            Files = files;
        }

        /// <summary>The result byte; 2 is a failure followed by an error code.</summary>
        public byte Result { get; }

        /// <summary>The error code; meaningful when the result is 2.</summary>
        public byte ErrorCode { get; }

        /// <summary>The module versions to patch.</summary>
        public IReadOnlyList<ModuleVersionRecord> Versions { get; }

        /// <summary>The patch files to upload.</summary>
        public IReadOnlyList<PatchFileRecord> Files { get; }

        /// <summary>True when the answer reports a failure.</summary>
        public bool Failed => Result == ModulePatchCodec.PreparePatchFailure;
    }
}
