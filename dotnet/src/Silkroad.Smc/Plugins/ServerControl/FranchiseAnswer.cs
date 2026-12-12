namespace Silkroad.Smc.Plugins.ServerControl
{
    /// <summary>The decoded 0xB205 franchise refresh answer.</summary>
    public sealed class FranchiseAnswer
    {
        internal FranchiseAnswer(byte result, uint count)
        {
            Result = result;
            Count = count;
        }

        /// <summary>The result byte; 1 means success.</summary>
        public byte Result { get; }

        /// <summary>The u32 count, meaningful only when the result is 1; not confirmed against a server.</summary>
        public uint Count { get; }

        /// <summary>True when the answer reports success.</summary>
        public bool Ok => Result == ServerControlCodec.ResultSuccess;
    }
}
