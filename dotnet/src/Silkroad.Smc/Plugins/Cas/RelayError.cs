namespace Silkroad.Smc.Plugins.Cas
{
    /// <summary>The decoded 0xB203 relay failure.</summary>
    public sealed class RelayError
    {
        internal RelayError(ushort bodyId, ushort opcode)
        {
            BodyId = bodyId;
            Opcode = opcode;
        }

        /// <summary>The relay body id of the request that failed.</summary>
        public ushort BodyId { get; }

        /// <summary>The inner opcode of the request that failed.</summary>
        public ushort Opcode { get; }
    }
}
