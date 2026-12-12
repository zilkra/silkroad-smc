namespace Silkroad.Smc.Plugins.SrScheduler
{
    /// <summary>
    /// The 0x401B request that updates the selected schedule. The widths of the fields are not confirmed against a
    /// server: the first is written as one byte and the rest as u32.
    /// </summary>
    public sealed class ScheduleUpdateRequest
    {
        /// <summary>The first field, written as one byte. Not confirmed against a server.</summary>
        public byte Field1 { get; set; }

        /// <summary>The second field. Not confirmed against a server.</summary>
        public uint Field2 { get; set; }

        /// <summary>The schedule index. Its width is not confirmed against a server.</summary>
        public uint ScheduleIndex { get; set; }

        /// <summary>The fourth field. Not confirmed against a server.</summary>
        public uint Field4 { get; set; }
    }
}
