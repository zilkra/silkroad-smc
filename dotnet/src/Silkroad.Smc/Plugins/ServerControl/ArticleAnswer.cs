namespace Silkroad.Smc.Plugins.ServerControl
{
    /// <summary>The decoded 0xB202 article refresh answer.</summary>
    public sealed class ArticleAnswer
    {
        internal ArticleAnswer(ushort nodeId, byte result)
        {
            NodeId = nodeId;
            Result = result;
        }

        /// <summary>The node id of the module that answered.</summary>
        public ushort NodeId { get; }

        /// <summary>The result byte: 1 = article refreshed, anything else = failed.</summary>
        public byte Result { get; }

        /// <summary>True when the module refreshed its articles.</summary>
        public bool Ok => Result == ServerControlCodec.ResultSuccess;
    }
}
