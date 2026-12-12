namespace Silkroad.Smc.Plugins.Cas
{
    /// <summary>An answer whose handler the export did not decode: the opcode is checked and the body is kept verbatim.</summary>
    public sealed class RawResult
    {
        internal RawResult(byte[] body)
        {
            Body = body;
        }

        /// <summary>The answer body, unchanged.</summary>
        public byte[] Body { get; }
    }
}
