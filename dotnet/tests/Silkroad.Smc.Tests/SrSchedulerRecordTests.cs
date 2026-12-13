using System;
using Silkroad.Net;
using Silkroad.Smc.Plugins.SrScheduler;
using Xunit;

namespace Silkroad.Smc.Tests
{
    /// <summary>The schedule record of SR_Scheduler: a record that was read is written back unchanged.</summary>
    public class SrSchedulerRecordTests
    {
        [Fact]
        public void ARecordThatWasReadIsWrittenBackUnchanged()
        {
            byte[] raw = new byte[0x913];
            for (int i = 0; i < raw.Length; i++)
            {
                raw[i] = (byte)(i * 7 + 3);
            }
            Assert.True(SrSchedulerCodec.TryDecodeScheduleRecord(raw, out ScheduleRecord? record));
            Assert.Equal(raw, SrSchedulerCodec.EncodeScheduleRecord(record!));
            Assert.Equal(0x18110a03u, record!.ScheduleIndex);
            Assert.Equal((ushort)(raw[8] | (raw[9] << 8)), record.Start.Year);
            Assert.Equal((uint)(raw[20] | (raw[21] << 8) | (raw[22] << 16) | (raw[23] << 24)), record.Start.Reserved);
            Assert.Equal((uint)(raw[0x37] | (raw[0x38] << 8) | (raw[0x39] << 16) | (raw[0x3a] << 24)), record.DurationSeconds);
            Assert.False(SrSchedulerCodec.TryDecodeScheduleRecord(new byte[0x912], out _));
        }

        [Fact]
        public void ATextThatDoesNotFitItsBufferIsRefused()
        {
            ScheduleRecord record = new ScheduleRecord();
            Assert.False(record.SetParam(new string('x', 256)));
            Assert.True(record.SetParam(new string('x', 255)));
            Assert.False(record.SetDescription(new string('x', 2000)));
        }

        [Fact]
        public void TheEndOfAType10ScheduleRollsOverALeapDay()
        {
            ScheduleRecord record = new ScheduleRecord
            {
                Type = 10,
                DurationSeconds = 10,
                Start = new ScheduleTime { Year = 2028, Month = 2, Day = 28 },
                StartHour = 23,
                StartMinute = 59,
                StartSecond = 55
            };
            Assert.True(SrSchedulerCodec.PrepareScheduleRecord(record, out string? error));
            Assert.Null(error);
            Assert.Equal("2028-02-28 23:59:55", record.Start.ToString());
            Assert.Equal("2028-02-29 00:00:15", record.End.ToString());
        }

        [Fact]
        public void ACreateRecordThatBreaksTheConsolesRulesGivesNoMessage()
        {
            ScheduleRecord record = new ScheduleRecord { Type = 1, DurationSeconds = 0 };
            Packet packet = SrSchedulerCodec.BuildScheduleCreate(5, record);
            Assert.Equal(0, packet.Opcode);
            Assert.False(SrSchedulerCodec.PrepareScheduleRecord(record, out string? error));
            Assert.Contains("Duration", error);
        }
    }
}
