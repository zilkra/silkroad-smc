namespace Silkroad.Smc.Plugins.Notice
{
    /// <summary>
    /// The decoded answer of one of the three notice writes: one byte, 1 = success, anything else = failure
    /// (Notice.dll handlers at 0x10001730, 0x10001870 and 0x10001950). An empty body is accepted and has no result;
    /// it counts as a failure, because retail would read past the end.
    /// </summary>
    public sealed class NoticeWriteResult
    {
        internal NoticeWriteResult(bool hasResult, byte result)
        {
            HasResult = hasResult;
            Result = result;
        }

        /// <summary>True when the answer had at least one body byte.</summary>
        public bool HasResult { get; }

        /// <summary>The first body byte: 1 = success; 0 when there is none.</summary>
        public byte Result { get; }

        /// <summary>True when the write succeeded (the answer is present and its result is 1).</summary>
        public bool Ok => HasResult && Result == 1;
    }
}
