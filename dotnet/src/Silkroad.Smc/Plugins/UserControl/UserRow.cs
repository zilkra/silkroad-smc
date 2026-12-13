using System;
using System.Globalization;

namespace Silkroad.Smc.Plugins.UserControl
{
    /// <summary>
    /// One user of a 0xB200 page. Names follow the console's list columns (UserControl.dll list code and the GlobalManager writer
    /// that fills the row). Earlier versions named these fields AccountId, CharId, Text, ClassByte, Tariff and Ip, which was wrong.
    /// </summary>
    public sealed class UserRow
    {
        internal UserRow(uint clientIp, uint jid, byte grade, byte[] userId, byte contentId, ushort shardId, byte[] loginTime)
        {
            ClientIp = clientIp;
            Jid = jid;
            Grade = grade;
            UserId = userId;
            ContentId = contentId;
            ShardId = shardId;
            LoginTime = loginTime;
        }

        /// <summary>Column "IP": the four bytes in memory order are the dotted address (<see cref="ClientIpText"/>).</summary>
        public uint ClientIp { get; }

        /// <summary>Column "Index[jid]"; the ban relay uses the same number.</summary>
        public uint Jid { get; }

        /// <summary>Column "UserGrade": 0 invalid, 1 official, 2 charged, 3 franchised (pcbang), 4 gratis (free).</summary>
        public byte Grade { get; }

        /// <summary>Column "UserID", raw bytes. A ban must match this text exactly.</summary>
        public byte[] UserId { get; }

        /// <summary>Column "Content": the console turns the id into a name with its own table.</summary>
        public byte ContentId { get; }

        /// <summary>Column "Shard": the console resolves it with its shard table.</summary>
        public ushort ShardId { get; }

        /// <summary>The login time, 16 raw bytes: a Windows SYSTEMTIME (eight little-endian u16).</summary>
        public byte[] LoginTime { get; }

        /// <summary>The address as dotted text, for example 10.0.0.7.</summary>
        public string ClientIpText =>
            (ClientIp & 0xff).ToString(CultureInfo.InvariantCulture) + "." + ((ClientIp >> 8) & 0xff).ToString(CultureInfo.InvariantCulture) + "." +
            ((ClientIp >> 16) & 0xff).ToString(CultureInfo.InvariantCulture) + "." + (ClientIp >> 24).ToString(CultureInfo.InvariantCulture);

        /// <summary>The console's text for <see cref="Grade"/>.</summary>
        public string GradeText
        {
            get
            {
                switch (Grade)
                {
                    case 0: return "invalid";
                    case 1: return "official";
                    case 2: return "charged";
                    case 3: return "franchised (pcbang)";
                    case 4: return "gratis (free)";
                    default: return "unknown";
                }
            }
        }

        /// <summary>The login time as <c>YYYY-MM-DD hh:mm:ss</c> (the day of week word is skipped, like the console does).</summary>
        public string LoginTimeText
        {
            get
            {
                ushort W(int i) => (ushort)(LoginTime[2 * i] | (LoginTime[2 * i + 1] << 8));
                return W(0).ToString("0000", CultureInfo.InvariantCulture) + "-" + W(1).ToString("00", CultureInfo.InvariantCulture) + "-" +
                    W(3).ToString("00", CultureInfo.InvariantCulture) + " " + W(4).ToString("00", CultureInfo.InvariantCulture) + ":" +
                    W(5).ToString("00", CultureInfo.InvariantCulture) + ":" + W(6).ToString("00", CultureInfo.InvariantCulture);
            }
        }

        /// <summary>The day of week word of the login time (0 = Sunday).</summary>
        public ushort LoginDayOfWeek => (ushort)(LoginTime[4] | (LoginTime[5] << 8));
    }
}
