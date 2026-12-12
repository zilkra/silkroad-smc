using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.SrUserData
{
    /// <summary>A decoded 0x800C item page. Each record is 23 raw bytes (CAPTURE_GATED layout).</summary>
    public sealed class ItemPageResult
    {
        internal ItemPageResult(byte result, bool failed, byte errorCode, byte first, byte second,
            IReadOnlyList<byte[]> records)
        {
            Result = result;
            Failed = failed;
            ErrorCode = errorCode;
            First = first;
            Second = second;
            Records = records;
        }

        /// <summary>The result byte; 2 means the query failed.</summary>
        public byte Result { get; }

        /// <summary>True when the result byte was 2.</summary>
        public bool Failed { get; }

        /// <summary>The error code of a failed page; 0 otherwise.</summary>
        public byte ErrorCode { get; }

        /// <summary>The first header byte.</summary>
        public byte First { get; }

        /// <summary>The second header byte.</summary>
        public byte Second { get; }

        /// <summary>The 23-byte records of the page, verbatim.</summary>
        public IReadOnlyList<byte[]> Records { get; }
    }
}
