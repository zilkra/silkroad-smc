using System;

namespace Silkroad.Smc.Plugins.SrUserLog
{
    /// <summary>One 0xA0 cash-log record of a 0x800B page. CAPTURE_GATED: only the five leading shorts are used.</summary>
    public sealed class CashLogRecord
    {
        internal CashLogRecord(ushort[] date, byte[] raw)
        {
            Date = date;
            Raw = raw;
        }

        /// <summary>The five leading u16 of the record, formatted by the console as a date and time.</summary>
        public ushort[] Date { get; }

        /// <summary>The whole 0xA0 record, verbatim.</summary>
        public byte[] Raw { get; }
    }
}
