using System.Text;

namespace Silkroad.Smc.Plugins.UserControl
{
    /// <summary>One user of a 0xB200 page.</summary>
    public sealed class UserRow
    {
        internal UserRow(uint accountId, uint charId, byte grade, byte[] text, byte classByte, ushort tariff, byte[] ip)
        {
            AccountId = accountId;
            CharId = charId;
            Grade = grade;
            Text = text;
            ClassByte = classByte;
            Tariff = tariff;
            Ip = ip;
        }

        /// <summary>The account id.</summary>
        public uint AccountId { get; }

        /// <summary>The character id.</summary>
        public uint CharId { get; }

        /// <summary>A byte of the row that the console stores without naming it (grade or tariff class: not settled).</summary>
        public byte Grade { get; }

        /// <summary>The row's text, raw bytes. It is probably the account name; only the console's reader is known.</summary>
        public byte[] Text { get; }

        /// <summary>A second unnamed byte of the row.</summary>
        public byte ClassByte { get; }

        /// <summary>An unnamed u16 of the row.</summary>
        public ushort Tariff { get; }

        /// <summary>The 16 byte client address field, raw.</summary>
        public byte[] Ip { get; }

        /// <summary>The address field as text: the bytes up to the first zero byte.</summary>
        public string IpText
        {
            get
            {
                int end = System.Array.IndexOf(Ip, (byte)0);
                return Encoding.ASCII.GetString(Ip, 0, end < 0 ? Ip.Length : end);
            }
        }
    }
}
