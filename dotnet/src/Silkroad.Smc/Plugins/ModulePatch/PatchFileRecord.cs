namespace Silkroad.Smc.Plugins.ModulePatch
{
    /// <summary>
    /// One 0x226 patch file record. The export uses the NUL-terminated name at +0xB and directory at +0x10B to build
    /// the temporary path and treats "." as the temporary root; the rest is opaque and kept in <see cref="Raw"/>.
    /// </summary>
    public sealed class PatchFileRecord
    {
        internal PatchFileRecord(uint fileId, byte[] name, byte[] directory, byte[] raw)
        {
            FileId = fileId;
            Name = name;
            Directory = directory;
            Raw = raw;
        }

        /// <summary>The u32 file id at +0; its meaning follows the download server's record and is not confirmed.</summary>
        public uint FileId { get; }

        /// <summary>The file name at +0xB, raw bytes (up to its NUL).</summary>
        public byte[] Name { get; }

        /// <summary>The directory at +0x10B, raw bytes; "." means the temporary root.</summary>
        public byte[] Directory { get; }

        /// <summary>The whole 0x226 record, unchanged.</summary>
        public byte[] Raw { get; }
    }
}
