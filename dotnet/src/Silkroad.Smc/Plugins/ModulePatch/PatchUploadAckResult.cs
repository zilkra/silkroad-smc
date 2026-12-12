namespace Silkroad.Smc.Plugins.ModulePatch
{
    /// <summary>The decoded 0xB100 patch upload acknowledgement.</summary>
    public sealed class PatchUploadAckResult
    {
        internal PatchUploadAckResult(byte result)
        {
            Result = result;
        }

        /// <summary>The result byte; 1 starts the upload of the patch data.</summary>
        public byte Result { get; }

        /// <summary>True when the upload starts.</summary>
        public bool Started => Result == 1;
    }
}
