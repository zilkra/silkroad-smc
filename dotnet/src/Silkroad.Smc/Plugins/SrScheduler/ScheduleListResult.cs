namespace Silkroad.Smc.Plugins.SrScheduler
{
    /// <summary>
    /// The 0x801A answer to the 0x401A request. Only the two leading bytes are interpreted: the rest of the body is
    /// not confirmed against a server, so it is not read and any trailing bytes are ignored.
    /// </summary>
    public sealed class ScheduleListResult
    {
        internal ScheduleListResult(byte field1, byte field2)
        {
            Field1 = field1;
            Field2 = field2;
        }

        /// <summary>The first byte of the answer.</summary>
        public byte Field1 { get; }

        /// <summary>The second byte of the answer.</summary>
        public byte Field2 { get; }
    }
}
