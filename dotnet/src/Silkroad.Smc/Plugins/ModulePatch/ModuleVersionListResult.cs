using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.ModulePatch
{
    /// <summary>The decoded 0xB003 module version list.</summary>
    public sealed class ModuleVersionListResult
    {
        internal ModuleVersionListResult(byte result, IReadOnlyList<ModuleVersionRecord> modules)
        {
            Result = result;
            Modules = modules;
        }

        /// <summary>The result byte; 2 means the version data cannot be retrieved.</summary>
        public byte Result { get; }

        /// <summary>The modules; empty when the result is 2.</summary>
        public IReadOnlyList<ModuleVersionRecord> Modules { get; }

        /// <summary>True when the answer reports a failure.</summary>
        public bool Error => Result == ModulePatchCodec.ModuleVersionListError;
    }
}
