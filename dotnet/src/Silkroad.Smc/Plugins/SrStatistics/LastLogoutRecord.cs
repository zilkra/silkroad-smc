namespace Silkroad.Smc.Plugins.SrStatistics
{
    /// <summary>
    /// One kind 3 (Char LastLogout) record: two timestamps, two levels and two counts, as the retail console shows
    /// them (columns Begin Time, End Time, Begin Level, End Level, Logout Count, Total Count).
    /// </summary>
    public sealed class LastLogoutRecord
    {
        internal LastLogoutRecord(string beginTime, string endTime, byte beginLevel, byte endLevel, uint logoutCount, uint totalCount)
        {
            BeginTime = beginTime;
            EndTime = endTime;
            BeginLevel = beginLevel;
            EndLevel = endLevel;
            LogoutCount = logoutCount;
            TotalCount = totalCount;
        }

        /// <summary>The begin time, <c>year-MM-dd hh:mm:ss</c>.</summary>
        public string BeginTime { get; }

        /// <summary>The end time, <c>year-MM-dd hh:mm:ss</c>.</summary>
        public string EndTime { get; }

        /// <summary>The first level of the level bucket.</summary>
        public byte BeginLevel { get; }

        /// <summary>The last level of the level bucket.</summary>
        public byte EndLevel { get; }

        /// <summary>The number of characters of the bucket that logged out in the period.</summary>
        public uint LogoutCount { get; }

        /// <summary>The number of characters of the bucket.</summary>
        public uint TotalCount { get; }
    }
}
