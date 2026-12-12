namespace Silkroad.Smc.Plugins.Security
{
    /// <summary>
    /// The opaque answer body of one of the 0xB30x opcodes. Its console handler was never recovered in a form that
    /// shows a field, so the body is kept verbatim and nothing is read from it.
    /// </summary>
    public sealed class RawResult
    {
        internal RawResult(byte[] body)
        {
            Body = body;
        }

        /// <summary>The whole answer body, raw.</summary>
        public byte[] Body { get; }
    }
}
