using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.SrUserLog
{
    /// <summary>A decoded 0x800B cash-log page.</summary>
    public sealed class CashLogResult
    {
        internal CashLogResult(byte result, IReadOnlyList<CashLogRecord> records)
        {
            Result = result;
            Records = records;
        }

        /// <summary>The result byte; 2 means the query failed and no record follows.</summary>
        public byte Result { get; }

        /// <summary>The records of the page.</summary>
        public IReadOnlyList<CashLogRecord> Records { get; }
    }
}
