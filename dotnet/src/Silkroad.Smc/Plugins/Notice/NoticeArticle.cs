namespace Silkroad.Smc.Plugins.Notice
{
    /// <summary>One article of a 0xB206 notice list.</summary>
    public sealed class NoticeArticle
    {
        internal NoticeArticle(uint id, byte flag, byte[] subject, byte[] text, byte[] editDate)
        {
            Id = id;
            Flag = flag;
            Subject = subject;
            Text = text;
            EditDate = editDate;
        }

        /// <summary>The article id.</summary>
        public uint Id { get; }

        /// <summary>The content id: the byte after the id, the second column of the notice table.</summary>
        public byte Flag { get; }

        /// <summary>The subject, raw bytes.</summary>
        public byte[] Subject { get; }

        /// <summary>The article text, raw bytes.</summary>
        public byte[] Text { get; }

        /// <summary>
        /// The 16-byte EditDate column, raw. Unconfirmed: its layout is not shown; a 16-byte
        /// SYSTEMTIME-like value is likely.
        /// </summary>
        public byte[] EditDate { get; }
    }
}
