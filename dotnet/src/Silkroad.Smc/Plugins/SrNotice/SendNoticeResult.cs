namespace Silkroad.Smc.Plugins.SrNotice
{
    /// <summary>The decoded 0x8004 answer to a relayed send-notice request.</summary>
    public sealed class SendNoticeResult
    {
        internal SendNoticeResult(byte result, ushort shardId, byte[] text)
        {
            Result = result;
            ShardId = shardId;
            Text = text;
        }

        /// <summary>The first body byte. 1 means the notice was sent and the echoed text follows.</summary>
        public byte Result { get; }

        /// <summary>
        /// The two-byte id that follows the result. Live check 2026-12-11: the retail answer to a notice relayed to
        /// body 7 carries 3, the shard id, so this is the shard id rather than the relay body id.
        /// </summary>
        public ushort ShardId { get; }

        /// <summary>The echoed notice text, raw bytes; empty when <see cref="Result"/> is not 1.</summary>
        public byte[] Text { get; }
    }
}
