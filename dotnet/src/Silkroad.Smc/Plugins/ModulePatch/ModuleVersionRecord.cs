namespace Silkroad.Smc.Plugins.ModulePatch
{
    /// <summary>
    /// One 0x14C module version record. Only the module id at +6, the u32 version at +7 and the NUL-terminated name
    /// at +0xB are used by the export; the rest is opaque and kept in <see cref="Raw"/>.
    /// </summary>
    public sealed class ModuleVersionRecord
    {
        internal ModuleVersionRecord(byte moduleId, uint version, byte[] name, byte[] raw)
        {
            ModuleId = moduleId;
            Version = version;
            Name = name;
            Raw = raw;
        }

        /// <summary>The module id at +6.</summary>
        public byte ModuleId { get; }

        /// <summary>The u32 version at +7.</summary>
        public uint Version { get; }

        /// <summary>The module name at +0xB, raw bytes (up to its NUL).</summary>
        public byte[] Name { get; }

        /// <summary>The whole 0x14C record, unchanged.</summary>
        public byte[] Raw { get; }
    }
}
