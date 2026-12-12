using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.SrUserLog
{
    /// <summary>A decoded 0xB404 SM log page.</summary>
    public sealed class SmLogResult
    {
        internal SmLogResult(byte result, IReadOnlyList<SmLogRecord> records)
        {
            Result = result;
            Records = records;
        }

        /// <summary>The result byte; 2 means the query failed and no record follows.</summary>
        public byte Result { get; }

        /// <summary>The records of the page.</summary>
        public IReadOnlyList<SmLogRecord> Records { get; }
    }
}
