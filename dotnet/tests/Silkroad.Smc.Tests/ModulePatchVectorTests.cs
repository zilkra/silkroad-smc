using System;
using System.Collections.Generic;
using System.Text;
using Silkroad.Net;
using Silkroad.Smc.Plugins.ModulePatch;
using Xunit;

namespace Silkroad.Smc.Tests
{
    /// <summary>Runs vectors/&lt;game build&gt;/module_patch.txt.</summary>
    public class ModulePatchVectorTests
    {
        private const string File = "module_patch.txt";

        public static IEnumerable<object[]> Cases() => VectorFile.Names(File);

        [Fact]
        public void TheFileHoldsAllItsCases()
        {
            Assert.True(VectorFile.Load(File).Count >= 79);
        }

        [Theory]
        [MemberData(nameof(Cases))]
        public void Case(string name)
        {
            VectorCase c = VectorFile.Find(File, name);
            switch (c.Raw("kind"))
            {
                case "request":
                    VectorChecks.AssertBuilt(c, Built(c));
                    break;

                case "upload_ack":
                    bool ackOk = ModulePatchCodec.TryParsePatchUploadAck(VectorChecks.PacketOf(c), out PatchUploadAckResult? ack, out string? ackError);
                    if (VectorChecks.AssertDecoded(c, ackOk))
                    {
                        Assert.Null(ackError);
                        Assert.Equal(c.Num("result_u8"), (uint)ack!.Result);
                        Assert.Equal(c.Flag("started"), ack.Started);
                    }
                    else
                    {
                        Assert.NotNull(ackError);
                    }
                    break;

                case "version_list":
                    bool listOk = ModulePatchCodec.TryParseModuleVersionList(VectorChecks.PacketOf(c), out ModuleVersionListResult? list, out string? listError);
                    if (VectorChecks.AssertDecoded(c, listOk))
                    {
                        Assert.Null(listError);
                        Assert.Equal(c.Num("result_u8"), (uint)list!.Result);
                        Assert.Equal(c.Flag("error"), list.Error);
                        Assert.Equal(c.Dec("modules"), list.Modules.Count);
                        for (int i = 0; i < list.Modules.Count; i++)
                        {
                            string p = "m" + i + "_";
                            Assert.Equal(c.Num(p + "id_u8"), (uint)list.Modules[i].ModuleId);
                            Assert.Equal(c.Num(p + "version_u32"), list.Modules[i].Version);
                            Assert.Equal(c.Bytes(p + "name"), list.Modules[i].Name);
                            if (c.Has(p + "raw"))
                            {
                                Assert.Equal(c.Bytes(p + "raw"), list.Modules[i].Raw);
                            }
                        }
                    }
                    else
                    {
                        Assert.NotNull(listError);
                    }
                    break;

                case "prepare_patch":
                    bool prepareOk = ModulePatchCodec.TryParsePreparePatchResult(VectorChecks.PacketOf(c), out PreparePatchResult? prepare, out string? prepareError);
                    if (VectorChecks.AssertDecoded(c, prepareOk))
                    {
                        Assert.Null(prepareError);
                        Assert.Equal(c.Num("result_u8"), (uint)prepare!.Result);
                        Assert.Equal(c.Flag("failed"), prepare.Failed);
                        Assert.Equal(c.Num("error_code_u8"), (uint)prepare.ErrorCode);
                        Assert.Equal(c.Dec("versions"), prepare.Versions.Count);
                        for (int i = 0; i < prepare.Versions.Count; i++)
                        {
                            string p = "v" + i + "_";
                            Assert.Equal(c.Num(p + "id_u8"), (uint)prepare.Versions[i].ModuleId);
                            Assert.Equal(c.Num(p + "version_u32"), prepare.Versions[i].Version);
                            Assert.Equal(c.Bytes(p + "name"), prepare.Versions[i].Name);
                        }
                        Assert.Equal(c.Dec("files"), prepare.Files.Count);
                        for (int i = 0; i < prepare.Files.Count; i++)
                        {
                            string p = "f" + i + "_";
                            Assert.Equal(c.Num(p + "file_id_u32"), prepare.Files[i].FileId);
                            Assert.Equal(c.Bytes(p + "name"), prepare.Files[i].Name);
                            Assert.Equal(c.Bytes(p + "directory"), prepare.Files[i].Directory);
                        }
                    }
                    else
                    {
                        Assert.NotNull(prepareError);
                    }
                    break;

                case "progress":
                    bool progressOk = ModulePatchCodec.TryParsePatchProgress(VectorChecks.PacketOf(c), out PatchProgressResult? progress, out string? progressError);
                    if (VectorChecks.AssertDecoded(c, progressOk))
                    {
                        Assert.Null(progressError);
                        Assert.Equal(c.Num("flags_u8"), (uint)progress!.Flags);
                        Assert.Equal(c.Num("relay_phase_u8"), (uint)progress.RelayPhase);
                        Assert.Equal(c.Num("relay_done_u16"), (uint)progress.RelayDone);
                        Assert.Equal(c.Num("relay_total_u16"), (uint)progress.RelayTotal);
                        Assert.Equal(c.Num("db_phase_u8"), (uint)progress.DbPhase);
                        Assert.Equal(c.Num("db_percent_u8"), (uint)progress.DbPercent);
                    }
                    else
                    {
                        Assert.NotNull(progressError);
                    }
                    break;

                case "result_push":
                    bool resultOk = ModulePatchCodec.TryParsePatchResult(VectorChecks.PacketOf(c), out PatchResultPush? result, out string? resultError);
                    if (VectorChecks.AssertDecoded(c, resultOk))
                    {
                        Assert.Null(resultError);
                        Assert.Equal(c.Num("status_u8"), (uint)result!.Status);
                        Assert.Equal(c.Num("reason_u8"), (uint)result.Reason);
                        Assert.Equal(c.Flag("success"), result.Success);
                    }
                    else
                    {
                        Assert.NotNull(resultError);
                    }
                    break;

                case "file_request":
                    bool requestOk = ModulePatchCodec.TryParsePatchFileRequest(VectorChecks.PacketOf(c), out PatchFileRequestResult? request, out string? requestError);
                    if (VectorChecks.AssertDecoded(c, requestOk))
                    {
                        Assert.Null(requestError);
                        Assert.Equal(c.Num("file_id_u32"), request!.FileId);
                        Assert.Equal(c.Num("offset_u32"), request.Offset);
                    }
                    else
                    {
                        Assert.NotNull(requestError);
                    }
                    break;

                case "framework_1004":
                    bool frameworkOk = ModulePatchCodec.TryParseFramework1004(VectorChecks.PacketOf(c), out Framework1004Result? framework, out string? frameworkError);
                    if (VectorChecks.AssertDecoded(c, frameworkOk))
                    {
                        Assert.Null(frameworkError);
                        Assert.Equal(c.Num("a_u32"), framework!.A);
                        Assert.Equal(c.Num("b_u32"), framework.B);
                    }
                    else
                    {
                        Assert.NotNull(frameworkError);
                    }
                    break;

                case "text":
                    switch (c.Raw("name"))
                    {
                        case "prepare_error":
                            Assert.Equal(c.Str("text"), ModulePatchCodec.PrepareErrorText((byte)c.Num("value_u8")));
                            break;
                        case "patch_reason":
                            Assert.Equal(c.Str("text"), ModulePatchCodec.PatchReasonText((byte)c.Num("value_u8")));
                            break;
                        default:
                            throw new Xunit.Sdk.XunitException("unknown text name " + c.Raw("name"));
                    }
                    break;

                default:
                    throw new Xunit.Sdk.XunitException("unknown kind " + c.Raw("kind"));
            }
        }

        private static Packet Built(VectorCase c)
        {
            switch (c.Raw("message"))
            {
                case "versions":
                    return ModulePatchCodec.BuildModuleVersionListRequest();
                case "prepare_patch":
                    return ModulePatchCodec.BuildPreparePatchRequest((byte)c.Num("module_u8"), (byte)c.Num("content_u8"));
                case "file_ack":
                    return ModulePatchCodec.BuildPatchFileAck((byte)c.Num("status_u8"));
                case "upload":
                    return ModulePatchCodec.BuildPatchUpload(c.Bytes("current"), c.Str("description"), Files(c));
                default:
                    throw new Xunit.Sdk.XunitException("unknown message " + c.Raw("message"));
            }
        }

        private static PatchUploadFile[] Files(VectorCase c)
        {
            PatchUploadFile[] files = new PatchUploadFile[c.Dec("files")];
            for (int i = 0; i < files.Length; i++)
            {
                string p = "f" + i + "_";
                files[i] = new PatchUploadFile
                {
                    Name = Encoding.ASCII.GetBytes(c.Str(p + "name")),
                    Directory = Encoding.ASCII.GetBytes(c.Str(p + "dir")),
                    CompressedSize = c.Num(p + "size_u32")
                };
            }
            return files;
        }
    }
}
