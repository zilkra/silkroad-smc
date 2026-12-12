using System;

namespace Silkroad.Smc.Plugins.ModulePatch
{
    /// <summary>One file of the patch upload manifest.</summary>
    public sealed class PatchUploadFile
    {
        /// <summary>The file name, raw bytes; at most 0xFF bytes.</summary>
        public byte[] Name { get; set; } = Array.Empty<byte>();

        /// <summary>The directory, raw bytes; at most 0xFF bytes, empty is sent as ".".</summary>
        public byte[] Directory { get; set; } = Array.Empty<byte>();

        /// <summary>The compressed file size at +0x20B.</summary>
        public uint CompressedSize { get; set; }
    }
}
