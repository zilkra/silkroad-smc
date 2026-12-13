namespace Silkroad.Smc.Plugins.SrUserEdit
{
    /// <summary>
    /// The answer to an 0x4007 edit (opcode 0x8007), SR_UserEdit.dll FUN_100018a0: <c>[u8 result]</c>; result 2 is a failure
    /// and is followed by one error code byte; otherwise <c>[u8 mode][u8 page][payload]</c> (mode 0 answers a lookup, 1 an
    /// edit). The page payloads are kept raw.
    /// </summary>
    public sealed class EditResult
    {
        internal EditResult(byte[] body, byte result, bool failed, byte errorCode, byte mode, byte page, byte[] payload)
        {
            Body = body;
            Result = result;
            Failed = failed;
            ErrorCode = errorCode;
            Mode = mode;
            Page = page;
            Payload = payload;
        }

        /// <summary>The whole answer body, raw.</summary>
        public byte[] Body { get; }

        /// <summary>The result byte.</summary>
        public byte Result { get; }

        /// <summary>True when the server answered "failed" (result 2).</summary>
        public bool Failed { get; }

        /// <summary>The error code; only when <see cref="Failed"/>.</summary>
        public byte ErrorCode { get; }

        /// <summary>0 for a lookup answer, 1 for an edit answer; only when not failed.</summary>
        public byte Mode { get; }

        /// <summary>The page the answer is for; only when not failed.</summary>
        public byte Page { get; }

        /// <summary>The page payload after the mode and page bytes, raw; only when not failed.</summary>
        public byte[] Payload { get; }
    }
}
