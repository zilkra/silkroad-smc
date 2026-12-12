namespace Silkroad.Smc.Plugins.UserControl
{
    /// <summary>The decoded 0xB201 answer to a ban.</summary>
    public sealed class BanResult
    {
        internal BanResult(byte result, byte reason)
        {
            Result = result;
            Reason = reason;
        }

        /// <summary>The first body byte. 2 means the ban failed; any other value is the success text.</summary>
        public byte Result { get; }

        /// <summary>The failure reason (the byte after a result of 2); 0 otherwise.</summary>
        public byte Reason { get; }

        /// <summary>True when the ban failed.</summary>
        public bool Failed => Result == UserControlCodec.BanFailed;
    }
}
