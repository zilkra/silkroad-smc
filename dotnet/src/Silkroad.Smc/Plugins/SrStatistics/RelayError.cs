namespace Silkroad.Smc.Plugins.SrStatistics
{
    /// <summary>
    /// The GlobalManager's own relay failure (opcode 0xB203): <c>{u8 02, u16 target body, u16 inner opcode}</c>.
    /// The relay rewrites a successful 0xB203 reply to the inner opcode, so one that reaches a handler failed.
    /// </summary>
    public sealed class RelayError
    {
        internal RelayError(ushort bodyId, ushort opcode)
        {
            BodyId = bodyId;
            Opcode = opcode;
        }

        /// <summary>The target body id the relay could not reach.</summary>
        public ushort BodyId { get; }

        /// <summary>The inner opcode of the message that failed.</summary>
        public ushort Opcode { get; }
    }
}
