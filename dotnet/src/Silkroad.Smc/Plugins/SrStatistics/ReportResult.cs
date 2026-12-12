using System;
using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.SrStatistics
{
    /// <summary>
    /// The 0x8005 answer to a report request: a result byte; when it is 2, one error code; otherwise the report kind
    /// and its records.
    /// </summary>
    public sealed class ReportResult
    {
        internal ReportResult(byte result, byte errorCode, bool hasKind, byte kind, IReadOnlyList<ReportRow> rows)
        {
            Result = result;
            ErrorCode = errorCode;
            HasKind = hasKind;
            Kind = kind;
            Rows = rows;
        }

        /// <summary>The result byte; 2 is the query failure.</summary>
        public byte Result { get; }

        /// <summary>The failure code, set only when <see cref="Result"/> is 2.</summary>
        public byte ErrorCode { get; }

        /// <summary>True when the answer carries a report kind, which it does on success.</summary>
        public bool HasKind { get; }

        /// <summary>The report kind, set only when <see cref="HasKind"/> is true.</summary>
        public byte Kind { get; }

        /// <summary>The records of the report, in wire order. Empty on failure and for a kind the switch has no case for.</summary>
        public IReadOnlyList<ReportRow> Rows { get; }
    }
}
