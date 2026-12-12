using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.SrScheduler
{
    /// <summary>
    /// The 0x8020 answer to a schedule-log request: a result byte and the log rows. The rows are read only when the
    /// result is 1; any other result is a local failure message and leaves the list empty.
    /// </summary>
    public sealed class LogResult
    {
        internal LogResult(byte result, IReadOnlyList<LogRow> rows)
        {
            Result = result;
            Rows = rows;
        }

        /// <summary>The result byte; 1 means rows follow, anything else is a failure.</summary>
        public byte Result { get; }

        /// <summary>The log rows, in wire order; empty unless <see cref="Result"/> is 1.</summary>
        public IReadOnlyList<LogRow> Rows { get; }
    }
}
