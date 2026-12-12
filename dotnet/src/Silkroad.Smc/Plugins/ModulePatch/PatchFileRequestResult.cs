namespace Silkroad.Smc.Plugins.ModulePatch
{
    /// <summary>The decoded 0x6004 request for one patch file.</summary>
    public sealed class PatchFileRequestResult
    {
        internal PatchFileRequestResult(uint fileId, uint offset)
        {
            FileId = fileId;
            Offset = offset;
        }

        /// <summary>The file id.</summary>
        public uint FileId { get; }

        /// <summary>The start offset; whether it is a byte offset or a part index is not confirmed against a server.</summary>
        public uint Offset { get; }
    }
}
