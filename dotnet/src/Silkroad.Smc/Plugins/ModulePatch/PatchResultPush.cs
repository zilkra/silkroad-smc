namespace Silkroad.Smc.Plugins.ModulePatch
{
    /// <summary>The decoded 0x3102 terminal patch result push.</summary>
    public sealed class PatchResultPush
    {
        internal PatchResultPush(byte status, byte reason)
        {
            Status = status;
            Reason = reason;
        }

        /// <summary>The status byte; 1 means the patch upload is complete.</summary>
        public byte Status { get; }

        /// <summary>The failure reason; meaningful when the status is not 1.</summary>
        public byte Reason { get; }

        /// <summary>True when the patch upload completed.</summary>
        public bool Success => Status == ModulePatchCodec.PatchStatusSuccess;
    }
}
