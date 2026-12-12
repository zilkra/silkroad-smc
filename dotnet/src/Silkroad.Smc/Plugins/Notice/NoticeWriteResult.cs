namespace Silkroad.Smc.Plugins.Notice
{
    /// <summary>
    /// The decoded answer of one of the three notice writes. CAPTURE_GATED: the write-answer bodies were not
    /// decompiled, so the parser makes no retail claim: any body is accepted and, when one is present, its first
    /// byte is reported as <see cref="Result"/>.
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

        /// <summary>The first body byte (the family's usual result layout, an assumption); 0 when there is none.</summary>
        public byte Result { get; }
    }
}
