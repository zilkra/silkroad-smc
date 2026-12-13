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

        /// <summary>The first body byte: the result, 1 on success (ServerControl.dll FUN_10011a80).</summary>
        public byte First { get; }

        /// <summary>The second body byte: on a failure, the reason (0 invalid server id, 1 relaymsg failed, 2 invalid server).</summary>
        public byte Second { get; }

        /// <summary>The third body byte: the operation, 1 = start service, 2 = stop service.</summary>
        public byte Third { get; }

        /// <summary>The node id the operation was asked for.</summary>
        public ushort NodeId { get; }
    }
}
