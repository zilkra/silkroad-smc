namespace Silkroad.Smc.Plugins.SrScheduler
{
    /// <summary>
    /// The 0x4019 request of the schedule editor. The payload is four fields whose widths are not confirmed
    /// against a server; the builder writes each as a u32.
    /// </summary>
    public sealed class ScheduleCreateRequest
    {
        /// <summary>The first payload field. Not confirmed against a server.</summary>
        public uint Field1 { get; set; }

        /// <summary>The selected definition index. Its width is not confirmed against a server.</summary>
        public uint DefineIndex { get; set; }

        /// <summary>The third payload field. Not confirmed against a server.</summary>
        public uint Field3 { get; set; }

        /// <summary>The fourth payload field. Not confirmed against a server.</summary>
        public uint Field4 { get; set; }
    }
}
