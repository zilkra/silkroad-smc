namespace Silkroad.Smc.Plugins.SrUserData
{
    /// <summary>A decoded 0x8002 user/character page.</summary>
    public sealed class PageDataResult
    {
        internal PageDataResult(byte result, bool failed, byte errorCode, byte page, bool hasUserPage, UserPage user,
            byte[] payload)
        {
            Result = result;
            Failed = failed;
            ErrorCode = errorCode;
            Page = page;
            HasUserPage = hasUserPage;
            User = user;
            Payload = payload;
        }

        /// <summary>The result byte; 2 means the query failed.</summary>
        public byte Result { get; }

        /// <summary>True when the result byte was 2.</summary>
        public bool Failed { get; }

        /// <summary>The error code of a failed page; 0 otherwise.</summary>
        public byte ErrorCode { get; }

        /// <summary>The page number.</summary>
        public byte Page { get; }

        /// <summary>True when the page is 1 and <see cref="User"/> was decoded.</summary>
        public bool HasUserPage { get; }

        /// <summary>The decoded page-1 fields; the all-zero fields for any other page.</summary>
        public UserPage User { get; }

        /// <summary>Every page except 1, verbatim (CAPTURE_GATED); empty for page 1.</summary>
        public byte[] Payload { get; }
    }
}
