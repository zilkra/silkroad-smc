using System.Globalization;

namespace Silkroad.Smc.Plugins.SrScheduler
{
    /// <summary>
    /// A date-time of the schedule editor: six little-endian u16 (year, month, day, hour, minute, second) and four
    /// reserved bytes (SR_Scheduler.dll FUN_100034e0 writes them, FUN_10003f50 reads them). The console reads the
    /// year as a signed word. The 0x8020 occurrence time has the same 16 bytes.
    /// </summary>
    public sealed class ScheduleTime
    {
        /// <summary>The year.</summary>
        public ushort Year { get; set; }

        /// <summary>The month, 1 to 12.</summary>
        public ushort Month { get; set; }

        /// <summary>The day of the month.</summary>
        public ushort Day { get; set; }

        /// <summary>The hour.</summary>
        public ushort Hour { get; set; }

        /// <summary>The minute.</summary>
        public ushort Minute { get; set; }

        /// <summary>The second.</summary>
        public ushort Second { get; set; }

        /// <summary>The four reserved bytes as a u32. The console writes 0; kept so a record that was read can be written back unchanged.</summary>
        public uint Reserved { get; set; }

        /// <summary>The 16 bytes of a date-time, or null when they are not 16 bytes.</summary>
        public static ScheduleTime? FromBytes(byte[] bytes)
        {
            if (bytes == null || bytes.Length != 16)
            {
                return null;
            }
            return SrSchedulerCodec.TryReadTime(new BodyReader(bytes), out ScheduleTime time) ? time : null;
        }

        /// <summary>The text <c>YYYY-MM-DD hh:mm:ss</c> (the console formats the 0x8020 time with <c>%d-%02d-%02d %02d:%02d:%02d</c>, SR_Scheduler.dll FUN_100078c0).</summary>
        public override string ToString()
        {
            return ((short)Year).ToString(CultureInfo.InvariantCulture) + "-" + Month.ToString("00", CultureInfo.InvariantCulture) + "-" +
                Day.ToString("00", CultureInfo.InvariantCulture) + " " + Hour.ToString("00", CultureInfo.InvariantCulture) + ":" +
                Minute.ToString("00", CultureInfo.InvariantCulture) + ":" + Second.ToString("00", CultureInfo.InvariantCulture);
        }

        internal ScheduleTime Clone() => (ScheduleTime)MemberwiseClone();
    }
}
