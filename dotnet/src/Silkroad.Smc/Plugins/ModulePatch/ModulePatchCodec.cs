using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using Silkroad.Net;

namespace Silkroad.Smc.Plugins.ModulePatch
{
    /// <summary>
    /// The ModulePatch plugin of the console (the module patch uploader), as a pure codec: the version-list request,
    /// the prepare-patch request, the file acknowledgement, the upload manifest and the answers and pushes. The shared
    /// vectors in <c>vectors/&lt;game build&gt;/module_patch.txt</c> pin every message.
    /// <para>
    /// The plugin talks to the GlobalManager directly, not through the shard relay. The upload manifest is retail's
    /// 0x600D massive message, so the caller sends it with <see cref="SmcSession.RequestMassiveAsync"/>. This codec
    /// does no file access and has no upload loop.
    /// </para>
    /// </summary>
    public static class ModulePatchCodec
    {
        /// <summary>The module version list request (empty body).</summary>
        public const ushort OpModuleVersionListRequest = 0x7003;

        /// <summary>The prepare patch request.</summary>
        public const ushort OpPreparePatchRequest = 0x7104;

        /// <summary>The patch file acknowledgement.</summary>
        public const ushort OpPatchFileAck = 0xa004;

        /// <summary>The module version list answer.</summary>
        public const ushort OpModuleVersionList = 0xb003;

        /// <summary>The patch upload manifest (a 0x600D massive message).</summary>
        public const ushort OpPatchUpload = 0x7100;

        /// <summary>The patch upload acknowledgement.</summary>
        public const ushort OpPatchUploadAck = 0xb100;

        /// <summary>The prepare patch result.</summary>
        public const ushort OpPreparePatchResult = 0xb104;

        /// <summary>The relay and database progress push.</summary>
        public const ushort OpPatchProgress = 0x3101;

        /// <summary>The terminal patch result push.</summary>
        public const ushort OpPatchResult = 0x3102;

        /// <summary>The server's request for one patch file.</summary>
        public const ushort OpPatchFileRequest = 0x6004;

        /// <summary>The console framework message with two u32 values.</summary>
        public const ushort OpFramework1004 = 0x1004;

        /// <summary>The opcode of one served file chunk (the caller builds the chunk body itself).</summary>
        public const ushort OpFileData = 0x1001;

        /// <summary>The fixed size of a module version record, in bytes.</summary>
        public const int ModuleVersionRecordSize = 0x14c;

        /// <summary>The fixed size of a patch file record, in bytes.</summary>
        public const int PatchFileRecordSize = 0x226;

        /// <summary>The largest file chunk one frame carries, in bytes.</summary>
        public const int PatchFileChunkSize = 4090;

        /// <summary>The 0xB003 result byte that means the version data cannot be retrieved.</summary>
        public const byte ModuleVersionListError = 2;

        /// <summary>The 0xB104 result byte of a failure, followed by one error code.</summary>
        public const byte PreparePatchFailure = 2;

        /// <summary>The 0x3102 status byte that means the patch upload is complete.</summary>
        public const byte PatchStatusSuccess = 1;

        /// <summary>
        /// The 0xA004 status sent when a file is served. Which of the two values means "missing" and which means
        /// "bad offset" is not confirmed against a server; the export never compares them.
        /// </summary>
        public const byte FileAckServed = 1;

        /// <summary>The 0xA004 status sent on the file-serving failure paths; see <see cref="FileAckServed"/>.</summary>
        public const byte FileAckAbnormal = 0;

        /// <summary>The module version list request: an empty body.</summary>
        public static Packet BuildModuleVersionListRequest() => new Packet { Opcode = OpModuleVersionListRequest };

        /// <summary>
        /// The prepare patch request: <c>[u8 first byte][u8 second byte]</c>. Which byte is the module key and which
        /// is the menu choice is not confirmed against a server.
        /// </summary>
        public static Packet BuildPreparePatchRequest(byte firstByteModuleKey, byte secondByteMenuChoice) =>
            new Packet
            {
                Opcode = OpPreparePatchRequest,
                Body = new BodyWriter().U8(firstByteModuleKey).U8(secondByteMenuChoice).ToArray()
            };

        /// <summary>The patch file acknowledgement: <c>[u8 status]</c>.</summary>
        public static Packet BuildPatchFileAck(byte status) =>
            new Packet { Opcode = OpPatchFileAck, Body = new BodyWriter().U8(status).ToArray() };

        /// <summary>
        /// The patch upload manifest: <c>[record 0x14C][u16 file count]</c> then one <c>[record 0x226]</c> per file.
        /// The first record is the module's current version record with its u32 at +7 raised by one and its 0x40
        /// description bytes at +0xB replaced. A description of 0x40 bytes or more, a name or directory of 0x100
        /// bytes or more, more than 0xFFFF files or a current record shorter than 0x14C bytes gives an empty packet.
        /// The meaning of the version record bytes +4/+5 and of the byte at +0x225 is not confirmed against a server.
        /// </summary>
        public static Packet BuildPatchUpload(ReadOnlySpan<byte> current, string description, IReadOnlyList<PatchUploadFile> files, Encoding? encoding = null)
        {
            if (description == null)
            {
                throw new ArgumentNullException(nameof(description));
            }
            return BuildPatchUpload(current, WireText.Encode(description, encoding, nameof(description)), files);
        }

        /// <summary>The patch upload manifest with the description as raw bytes.</summary>
        public static Packet BuildPatchUpload(ReadOnlySpan<byte> current, ReadOnlySpan<byte> description, IReadOnlyList<PatchUploadFile> files)
        {
            if (files == null)
            {
                throw new ArgumentNullException(nameof(files));
            }
            if (current.Length < ModuleVersionRecordSize || description.Length >= 0x40 || files.Count > 0xffff)
            {
                return new Packet();
            }
            byte[] record = new byte[ModuleVersionRecordSize];
            current.Slice(0, ModuleVersionRecordSize).CopyTo(record);
            uint version = unchecked((uint)(record[7] | (record[8] << 8) | (record[9] << 16) | (record[10] << 24)) + 1);
            record[7] = (byte)version;
            record[8] = (byte)(version >> 8);
            record[9] = (byte)(version >> 16);
            record[10] = (byte)(version >> 24);
            for (int i = 0; i < 0x40; i++)
            {
                record[0x0b + i] = i < description.Length ? description[i] : (byte)0;
            }

            BodyWriter writer = new BodyWriter();
            writer.Bytes(record);
            writer.U16((ushort)files.Count);
            uint id = 0;
            for (int i = 0; i < files.Count; i++)
            {
                PatchUploadFile file = files[i];
                if (file == null || file.Name == null || file.Directory == null)
                {
                    return new Packet();
                }
                byte[] directory = file.Directory.Length == 0 ? new byte[] { (byte)'.' } : file.Directory;
                if (file.Name.Length >= 0x100 || directory.Length >= 0x100)
                {
                    return new Packet();
                }
                byte[] fileRecord = new byte[PatchFileRecordSize];
                PutU32(fileRecord, 0x000, id++);
                PutU32(fileRecord, 0x004, version);
                fileRecord[0x008] = record[4];
                fileRecord[0x009] = record[5];
                fileRecord[0x00a] = record[6];
                file.Name.CopyTo(fileRecord, 0x00b);
                directory.CopyTo(fileRecord, 0x10b);
                PutU32(fileRecord, 0x20b, file.CompressedSize);
                fileRecord[0x225] = 1;
                writer.Bytes(fileRecord);
            }
            return new Packet { Opcode = OpPatchUpload, Body = writer.ToArray() };
        }

        /// <summary>
        /// Reads one 0x14C module version record: module id at +6, u32 version at +7 and a NUL-terminated name at
        /// +0xB. The rest is opaque and kept in <see cref="ModuleVersionRecord.Raw"/>. A name without a NUL before the
        /// record ends is refused. Less than 0x14C bytes is refused.
        /// </summary>
        public static bool TryDecodeModuleVersionRecord(ReadOnlySpan<byte> data, [NotNullWhen(true)] out ModuleVersionRecord? result, [NotNullWhen(false)] out string? error)
        {
            result = null;
            if (data.Length < ModuleVersionRecordSize)
            {
                error = "truncated module version record";
                return false;
            }
            byte[] raw = data.Slice(0, ModuleVersionRecordSize).ToArray();
            if (!TryFixedCString(raw, 0x0b, ModuleVersionRecordSize - 0x0b, out byte[] name))
            {
                error = "module version record name is not NUL-terminated before the record ends";
                return false;
            }
            uint version = (uint)(raw[7] | (raw[8] << 8) | (raw[9] << 16) | (raw[10] << 24));
            result = new ModuleVersionRecord(raw[6], version, name, raw);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads one 0x226 patch file record: u32 file id at +0, a NUL-terminated name at +0xB and a NUL-terminated
        /// directory at +0x10B ("." means the temporary root). The rest is opaque and kept in
        /// <see cref="PatchFileRecord.Raw"/>. The file id follows the download server's record and is not confirmed
        /// against a server by this plugin. A name or directory without a NUL before the record ends is refused; less
        /// than 0x226 bytes is refused.
        /// </summary>
        public static bool TryDecodePatchFileRecord(ReadOnlySpan<byte> data, [NotNullWhen(true)] out PatchFileRecord? result, [NotNullWhen(false)] out string? error)
        {
            result = null;
            if (data.Length < PatchFileRecordSize)
            {
                error = "truncated patch file record";
                return false;
            }
            byte[] raw = data.Slice(0, PatchFileRecordSize).ToArray();
            if (!TryFixedCString(raw, 0x00b, PatchFileRecordSize - 0x00b, out byte[] name))
            {
                error = "patch file record name is not NUL-terminated before the record ends";
                return false;
            }
            if (!TryFixedCString(raw, 0x10b, PatchFileRecordSize - 0x10b, out byte[] directory))
            {
                error = "patch file record directory is not NUL-terminated before the record ends";
                return false;
            }
            uint fileId = (uint)(raw[0] | (raw[1] << 8) | (raw[2] << 16) | (raw[3] << 24));
            result = new PatchFileRecord(fileId, name, directory, raw);
            error = null;
            return true;
        }

        /// <summary>Reads the upload acknowledgement: exactly one <c>[u8 result]</c>; 1 starts the upload.</summary>
        public static bool TryParsePatchUploadAck(Packet packet, [NotNullWhen(true)] out PatchUploadAckResult? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpPatchUploadAck)
            {
                error = "wrong opcode";
                return false;
            }
            if (packet.Body.Length != 1)
            {
                error = "the body is not exactly one byte";
                return false;
            }
            result = new PatchUploadAckResult(packet.Body[0]);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the module version list: <c>[u8 result]</c> then, unless the result is 2, <c>[u8 more]</c> and
        /// <c>(record 0x14C, u8 more)</c> while the flag is non-zero. A result of 2 carries nothing else. Trailing
        /// bytes are refused.
        /// </summary>
        public static bool TryParseModuleVersionList(Packet packet, [NotNullWhen(true)] out ModuleVersionListResult? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpModuleVersionList)
            {
                error = "not a 0xb003 message";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status))
            {
                error = "empty body";
                return false;
            }
            List<ModuleVersionRecord> modules = new List<ModuleVersionRecord>();
            if (status == ModuleVersionListError)
            {
                if (reader.Remaining != 0)
                {
                    error = "trailing bytes after the error result";
                    return false;
                }
                result = new ModuleVersionListResult(status, modules);
                error = null;
                return true;
            }
            if (!TryReadVersionList(reader, modules, out error))
            {
                return false;
            }
            if (reader.Remaining != 0)
            {
                error = "trailing bytes after the last continuation flag";
                return false;
            }
            result = new ModuleVersionListResult(status, modules);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the prepare patch result: <c>[u8 result]</c>; a result of 2 is followed by one <c>[u8 error code]</c>
        /// and nothing else. Otherwise the 0xB003 version list follows, then a <c>[u8 more]</c> and
        /// <c>(record 0x226, u8 more)</c> file list while the flag is non-zero. Trailing bytes are refused.
        /// </summary>
        public static bool TryParsePreparePatchResult(Packet packet, [NotNullWhen(true)] out PreparePatchResult? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpPreparePatchResult)
            {
                error = "not a 0xb104 message";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status))
            {
                error = "empty body";
                return false;
            }
            List<ModuleVersionRecord> versions = new List<ModuleVersionRecord>();
            List<PatchFileRecord> files = new List<PatchFileRecord>();
            if (status == PreparePatchFailure)
            {
                if (!reader.TryU8(out byte code))
                {
                    error = "truncated: missing the prepare error code";
                    return false;
                }
                if (reader.Remaining != 0)
                {
                    error = "trailing bytes after the error code";
                    return false;
                }
                result = new PreparePatchResult(status, code, versions, files);
                error = null;
                return true;
            }
            if (!TryReadVersionList(reader, versions, out error))
            {
                return false;
            }
            if (!TryReadFileList(reader, files, out error))
            {
                return false;
            }
            if (reader.Remaining != 0)
            {
                error = "trailing bytes after the last continuation flag";
                return false;
            }
            result = new PreparePatchResult(status, 0, versions, files);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the progress push: <c>[u8 flags]</c>; bit 0 adds <c>[u8 relay phase]</c> and, for phase 2, two u16
        /// values; bit 1 adds <c>[u8 db phase]</c> and, for phase 2, one u8 percent. Other flag bits and trailing bytes
        /// are ignored, as retail ignores them.
        /// </summary>
        public static bool TryParsePatchProgress(Packet packet, [NotNullWhen(true)] out PatchProgressResult? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpPatchProgress)
            {
                error = "not a 0x3101 message";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte flags))
            {
                error = "empty body";
                return false;
            }
            byte relayPhase = 0;
            ushort relayDone = 0;
            ushort relayTotal = 0;
            byte dbPhase = 0;
            byte dbPercent = 0;
            if ((flags & 1) != 0)
            {
                if (!reader.TryU8(out relayPhase))
                {
                    error = "truncated: missing the relay phase";
                    return false;
                }
                if (relayPhase == 2)
                {
                    if (!reader.TryU16(out relayDone) || !reader.TryU16(out relayTotal))
                    {
                        error = "truncated: missing the relay status values";
                        return false;
                    }
                }
            }
            if ((flags & 2) != 0)
            {
                if (!reader.TryU8(out dbPhase))
                {
                    error = "truncated: missing the db phase";
                    return false;
                }
                if (dbPhase == 2 && !reader.TryU8(out dbPercent))
                {
                    error = "truncated: missing the db percent";
                    return false;
                }
            }
            result = new PatchProgressResult(flags, relayPhase, relayDone, relayTotal, dbPhase, dbPercent);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the terminal patch result: <c>[u8 status]</c> and, unless the status is 1, one
        /// <c>[u8 reason]</c>. Trailing bytes are refused.
        /// </summary>
        public static bool TryParsePatchResult(Packet packet, [NotNullWhen(true)] out PatchResultPush? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpPatchResult)
            {
                error = "not a 0x3102 message";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status))
            {
                error = "empty body";
                return false;
            }
            byte reason = 0;
            if (status != PatchStatusSuccess && !reader.TryU8(out reason))
            {
                error = "truncated: missing the failure reason";
                return false;
            }
            if (reader.Remaining != 0)
            {
                error = "trailing bytes after the result";
                return false;
            }
            result = new PatchResultPush(status, reason);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the server's file request: exactly <c>[u32 file id][u32 offset]</c>. Whether the second value is a
        /// byte offset or a part index is not confirmed against a server.
        /// </summary>
        public static bool TryParsePatchFileRequest(Packet packet, [NotNullWhen(true)] out PatchFileRequestResult? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpPatchFileRequest)
            {
                error = "not a 0x6004 message";
                return false;
            }
            if (packet.Body.Length != 8)
            {
                error = "body is not 8 bytes";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU32(out uint fileId) || !reader.TryU32(out uint offset))
            {
                error = "body is not 8 bytes";
                return false;
            }
            result = new PatchFileRequestResult(fileId, offset);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the console framework message: exactly <c>[u32 a][u32 b]</c>. What the two values mean is not
        /// confirmed against a server.
        /// </summary>
        public static bool TryParseFramework1004(Packet packet, [NotNullWhen(true)] out Framework1004Result? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpFramework1004)
            {
                error = "not a 0x1004 message";
                return false;
            }
            if (packet.Body.Length != 8)
            {
                error = "body is not 8 bytes";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU32(out uint a) || !reader.TryU32(out uint b))
            {
                error = "body is not 8 bytes";
                return false;
            }
            result = new Framework1004Result(a, b);
            error = null;
            return true;
        }

        /// <summary>The console's text for a prepare patch error code; an empty string for any code it does not name.</summary>
        public static string PrepareErrorText(byte errorCode)
        {
            switch (errorCode)
            {
                case 1:
                    return "another user patch in progress";
                case 2:
                    return "front server prepare patch fail";
                case 3:
                    return "DB error";
                default:
                    return "";
            }
        }

        /// <summary>The console's text for a patch failure reason; an empty string for any reason it does not name.</summary>
        public static string PatchReasonText(byte reason)
        {
            switch (reason)
            {
                case 1:
                    return "relay server offline";
                case 2:
                    return "fail to transfer patch data to relay server";
                case 3:
                    return "service operating";
                case 4:
                    return "recording db failed";
                default:
                    return "";
            }
        }

        private static bool TryReadVersionList(BodyReader reader, List<ModuleVersionRecord> modules, [NotNullWhen(false)] out string? error)
        {
            if (!reader.TryU8(out byte more))
            {
                error = "truncated: missing the list continuation flag";
                return false;
            }
            while (more != 0)
            {
                if (!reader.TryBytes(ModuleVersionRecordSize, out byte[] data))
                {
                    error = "truncated record";
                    return false;
                }
                if (!TryDecodeModuleVersionRecord(data, out ModuleVersionRecord? record, out error))
                {
                    return false;
                }
                modules.Add(record!);
                if (!reader.TryU8(out more))
                {
                    error = "truncated: missing the record continuation flag";
                    return false;
                }
            }
            error = null;
            return true;
        }

        private static bool TryReadFileList(BodyReader reader, List<PatchFileRecord> files, [NotNullWhen(false)] out string? error)
        {
            if (!reader.TryU8(out byte more))
            {
                error = "truncated: missing the list continuation flag";
                return false;
            }
            while (more != 0)
            {
                if (!reader.TryBytes(PatchFileRecordSize, out byte[] data))
                {
                    error = "truncated record";
                    return false;
                }
                if (!TryDecodePatchFileRecord(data, out PatchFileRecord? record, out error))
                {
                    return false;
                }
                files.Add(record!);
                if (!reader.TryU8(out more))
                {
                    error = "truncated: missing the record continuation flag";
                    return false;
                }
            }
            error = null;
            return true;
        }

        private static bool TryFixedCString(byte[] record, int offset, int width, out byte[] value)
        {
            int length = 0;
            while (length < width && record[offset + length] != 0)
            {
                length++;
            }
            if (length == width)
            {
                value = Array.Empty<byte>();
                return false;
            }
            value = new byte[length];
            Array.Copy(record, offset, value, 0, length);
            return true;
        }

        private static void PutU32(byte[] buffer, int offset, uint value)
        {
            buffer[offset] = (byte)value;
            buffer[offset + 1] = (byte)(value >> 8);
            buffer[offset + 2] = (byte)(value >> 16);
            buffer[offset + 3] = (byte)(value >> 24);
        }
    }
}
