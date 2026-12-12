namespace Silkroad.Smc.Plugins.ServerControl
{
    /// <summary>The decoded 0xB008 service start/stop answer.</summary>
    public sealed class ServiceAnswer
    {
        internal ServiceAnswer(byte first, byte second, byte third, ushort nodeId)
        {
            First = first;
            Second = second;
            Third = third;
            NodeId = nodeId;
        }

        /// <summary>The first body byte. It is probably the result (1 on success); not confirmed against a server.</summary>
        public byte First { get; }

        /// <summary>The second body byte, kept verbatim.</summary>
        public byte Second { get; }

        /// <summary>The third body byte, kept verbatim.</summary>
        public byte Third { get; }

        /// <summary>The node id the console looks up.</summary>
        public ushort NodeId { get; }
    }
}
