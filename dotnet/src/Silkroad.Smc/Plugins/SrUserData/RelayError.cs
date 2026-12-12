namespace Silkroad.Smc.Plugins.SrUserData
{
    /// <summary>A 0xB203 relay failure: the target body id and the inner opcode that failed.</summary>
    public sealed class RelayError
    {
        internal RelayError(ushort bodyId, ushort opcode)
        {
            BodyId = bodyId;
            Opcode = opcode;
        }

        /// <summary>The body id the request was relayed to.</summary>
        public ushort BodyId { get; }

        /// <summary>The inner opcode of the failed request.</summary>
        public ushort Opcode { get; }
    }
}
