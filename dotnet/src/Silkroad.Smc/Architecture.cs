using System;
using System.Collections.Generic;
using System.Text;

namespace Silkroad.Smc
{
    /// <summary>One shard of the server architecture (a record of the shard list).</summary>
    public sealed class ShardEntry
    {
        internal ShardEntry(ushort id, ushort users, byte[] record)
        {
            Id = id;
            Users = users;
            Record = record;
            MaxUsers = (ushort)(record[0x224] | (record[0x225] << 8));
            ShardManagerId = (ushort)(record[0x226] | (record[0x227] << 8));
            Name = RecordText.At(record, 4, 32);
        }

        /// <summary>The shard id (the u16 at the start of the record).</summary>
        public ushort Id { get; }

        /// <summary>The users online in the shard (the u16 at offset 0x22d of the record).</summary>
        public ushort Users { get; }

        /// <summary>The most users the shard accepts.</summary>
        public ushort MaxUsers { get; }

        /// <summary>The body id of the shard's ShardManager: the id <see cref="SmcSession.RequestFromShardAsync"/> takes.</summary>
        public ushort ShardManagerId { get; }

        /// <summary>The raw bytes of the shard name.</summary>
        public byte[] Name { get; }

        /// <summary>
        /// The whole raw record (0x22f bytes). It has fields for the database connection strings: never print or log it.
        /// </summary>
        public byte[] Record { get; }
    }

    /// <summary>One server process of the cluster (a record of the process list).</summary>
    public sealed class ServerProcess
    {
        /// <summary>The process does not run.</summary>
        public const uint StateOffline = 0;

        /// <summary>The process runs, but its service is stopped.</summary>
        public const uint StateStandby = 4;

        /// <summary>The process runs and its service is started.</summary>
        public const uint StateOperating = 5;

        /// <summary>The process was closed.</summary>
        public const uint StateClosed = 8;

        internal ServerProcess(byte[] record, string program)
        {
            Id = (ushort)(record[0] | (record[1] << 8));
            ShardId = (ushort)(record[4] | (record[5] << 8));
            CertifierId = (ushort)(record[0xc] | (record[0xd] << 8));
            Port = (ushort)(record[0xe] | (record[0xf] << 8));
            State = (uint)(record[0x10] | (record[0x11] << 8) | (record[0x12] << 16) | (record[0x13] << 24));
            Program = program;
        }

        /// <summary>The body id or node id that the shard relay and the ServerControl requests take.</summary>
        public ushort Id { get; }

        /// <summary>The program, for example "SR_ShardManager". Empty when the program list does not name it.</summary>
        public string Program { get; }

        /// <summary>The shard it serves, or 0 for a process that serves no single shard.</summary>
        public ushort ShardId { get; }

        /// <summary>The id of the process it certifies against.</summary>
        public ushort CertifierId { get; }

        /// <summary>The TCP port it listens on.</summary>
        public ushort Port { get; }

        /// <summary>The run state: one of the State constants, or a value without a known name.</summary>
        public uint State { get; }
    }

    internal static class RecordText
    {
        // A fixed-size text field: up to the first zero byte.
        public static byte[] At(byte[] record, int offset, int size)
        {
            int length = Array.IndexOf(record, (byte)0, offset, size);
            return record.AsSpan(offset, length < 0 ? size : length - offset).ToArray();
        }
    }

    /// <summary>The server architecture the GlobalManager sends after a login (message 0xB002): nine lists of raw records.</summary>
    public sealed class Architecture
    {
        internal Architecture(IReadOnlyList<IReadOnlyList<byte[]>> lists, IReadOnlyList<ShardEntry> shards)
        {
            Lists = lists;
            Shards = shards;
            List<ServerProcess> servers = new List<ServerProcess>();
            foreach (byte[] record in lists[SessionCodec.ArchitectureServerList])
            {
                string program = "";
                foreach (byte[] entry in lists[SessionCodec.ArchitectureProgramList])
                {
                    if (entry[0] == record[0xa])
                    {
                        program = Encoding.ASCII.GetString(RecordText.At(entry, 1, 64));
                        break;
                    }
                }
                servers.Add(new ServerProcess(record, program));
            }
            Servers = servers;
        }

        /// <summary>The nine record lists in wire order. See <see cref="Servers"/> and <see cref="Shards"/> for the decoded ones.</summary>
        public IReadOnlyList<IReadOnlyList<byte[]>> Lists { get; }

        /// <summary>The shard list (list 5) decoded.</summary>
        public IReadOnlyList<ShardEntry> Shards { get; }

        /// <summary>The process list (list 7) decoded.</summary>
        public IReadOnlyList<ServerProcess> Servers { get; }
    }
}
