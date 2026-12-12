namespace Silkroad.Smc.Plugins.SrScheduler
{
    /// <summary>
    /// The 0x801B answer. Its handler was never recovered in a form that shows a field, so the body is kept verbatim
    /// and nothing is read from it.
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
