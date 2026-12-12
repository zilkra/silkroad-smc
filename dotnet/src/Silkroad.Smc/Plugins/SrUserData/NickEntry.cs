namespace Silkroad.Smc.Plugins.SrUserData
{
    /// <summary>One 0xC0 record of a 0x8008 nickname page.</summary>
    public sealed class NickEntry
    {
        internal NickEntry(byte[] name, byte[] nick)
        {
            Name = name;
            Nick = nick;
        }

        /// <summary>The character name, the first 128 record bytes up to the first zero byte.</summary>
        public byte[] Name { get; }

        /// <summary>The nickname, the next 64 record bytes up to the first zero byte.</summary>
        public byte[] Nick { get; }
    }
}
