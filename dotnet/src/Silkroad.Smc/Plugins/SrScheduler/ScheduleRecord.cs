using System;
using System.Text;

namespace Silkroad.Smc.Plugins.SrScheduler
{
    /// <summary>
    /// One schedule: 0x913 bytes, packed, little endian (SR_Scheduler.dll FUN_100034e0 builds it, FUN_10003f50 reads it,
    /// SR_ShardManager.exe FUN_004729a0 passes it to <c>_InsertSchedule</c>). Names follow the captions of the console dialog.
    /// </summary>
    public sealed class ScheduleRecord
    {
        /// <summary>The size of the text buffer <see cref="Param"/>.</summary>
        public const int ParamBytes = 256;

        /// <summary>The size of the text buffer <see cref="Description"/>.</summary>
        public const int DescriptionBytes = 2000;

        /// <summary>Offset 0x000, ScheduleIdx: 0 in a request, the server's number in an answer.</summary>
        public uint ScheduleIndex { get; set; }

        /// <summary>Offset 0x004, ScheduleDefineIdx.</summary>
        public uint DefineIndex { get; set; }

        /// <summary>Offset 0x008, the first day.</summary>
        public ScheduleTime Start { get; set; } = new ScheduleTime();

        /// <summary>Offset 0x018, the last day.</summary>
        public ScheduleTime End { get; set; } = new ScheduleTime();

        /// <summary>Offset 0x028, the type 1 to 10, see <see cref="SrSchedulerCodec.PrepareScheduleRecord"/>.</summary>
        public uint Type { get; set; }

        /// <summary>Offset 0x02C, "Type Data" (the day, week or month term).</summary>
        public uint TypeData { get; set; }

        /// <summary>Offset 0x030, 1 = Sunday to 7 = Saturday.</summary>
        public byte DayOfWeek { get; set; }

        /// <summary>Offset 0x031, the day.</summary>
        public byte Day { get; set; }

        /// <summary>Offset 0x032, the week.</summary>
        public byte Week { get; set; }

        /// <summary>Offset 0x033, the month.</summary>
        public byte Month { get; set; }

        /// <summary>Offset 0x034, the hour of the start time of day.</summary>
        public byte StartHour { get; set; }

        /// <summary>Offset 0x035, the minute of the start time of day.</summary>
        public byte StartMinute { get; set; }

        /// <summary>Offset 0x036, the second of the start time of day.</summary>
        public byte StartSecond { get; set; }

        /// <summary>Offset 0x037, the duration in seconds (days*86400 + hours*3600 + minutes*60 + seconds of the dialog).</summary>
        public uint DurationSeconds { get; set; }

        /// <summary>Offset 0x03B, "Repeat Min".</summary>
        public uint RepeatMinutes { get; set; }

        /// <summary>Offset 0x03F, "Active Min".</summary>
        public uint ActiveMinutes { get; set; }

        /// <summary>Offset 0x043, the 256-byte NUL-terminated "reserved" text buffer, raw.</summary>
        public byte[] Param { get; set; } = new byte[ParamBytes];

        /// <summary>Offset 0x143, the 2000-byte NUL-terminated description buffer, raw.</summary>
        public byte[] Description { get; set; } = new byte[DescriptionBytes];

        /// <summary>Stores a text in <see cref="Param"/> and clears the rest. False (nothing changed) when it does not fit with its NUL.</summary>
        public bool SetParam(string text, Encoding? encoding = null) => SetText(Param, text, encoding);

        /// <summary>Stores a text in <see cref="Description"/> and clears the rest. False (nothing changed) when it does not fit with its NUL.</summary>
        public bool SetDescription(string text, Encoding? encoding = null) => SetText(Description, text, encoding);

        /// <summary>The bytes of <see cref="Param"/> up to the first NUL.</summary>
        public byte[] ParamBytesUpToNul() => UpToNul(Param);

        /// <summary>The bytes of <see cref="Description"/> up to the first NUL.</summary>
        public byte[] DescriptionBytesUpToNul() => UpToNul(Description);

        /// <summary>A copy of this record.</summary>
        public ScheduleRecord Clone()
        {
            ScheduleRecord copy = (ScheduleRecord)MemberwiseClone();
            copy.Start = Start.Clone();
            copy.End = End.Clone();
            copy.Param = (byte[])Param.Clone();
            copy.Description = (byte[])Description.Clone();
            return copy;
        }

        private static bool SetText(byte[] buffer, string text, Encoding? encoding)
        {
            if (text == null)
            {
                throw new ArgumentNullException(nameof(text));
            }
            byte[] bytes = WireText.Encode(text, encoding, nameof(text));
            if (bytes.Length >= buffer.Length)
            {
                return false;
            }
            Array.Clear(buffer, 0, buffer.Length);
            Array.Copy(bytes, buffer, bytes.Length);
            return true;
        }

        private static byte[] UpToNul(byte[] buffer)
        {
            int length = 0;
            while (length < buffer.Length && buffer[length] != 0)
            {
                length++;
            }
            byte[] value = new byte[length];
            Array.Copy(buffer, value, length);
            return value;
        }
    }
}
