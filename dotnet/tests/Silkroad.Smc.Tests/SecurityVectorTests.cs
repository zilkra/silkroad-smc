using System;
using System.Collections.Generic;
using Silkroad.Net;
using Silkroad.Smc.Plugins.Security;
using Xunit;

namespace Silkroad.Smc.Tests
{
    /// <summary>Runs vectors/&lt;game build&gt;/security.txt.</summary>
    public class SecurityVectorTests
    {
        private const string File = "security.txt";

        public static IEnumerable<object[]> Cases() => VectorFile.Names(File);

        [Fact]
        public void TheFileHoldsAllItsCases()
        {
            Assert.True(VectorFile.Load(File).Count >= 116);
        }

        [Theory]
        [MemberData(nameof(Cases))]
        public void Case(string name)
        {
            VectorCase c = VectorFile.Find(File, name);
            switch (c.Raw("kind"))
            {
                case "add_description":
                    VectorChecks.AssertBuilt(c, SecurityCodec.BuildAddDescription(c.Str("name"), c.Str("description")));
                    break;

                case "delete_description":
                    VectorChecks.AssertBuilt(c, SecurityCodec.BuildDeleteDescription(c.Num("description_id_u32")));
                    break;

                case "assign_description":
                    VectorChecks.AssertBuilt(c, SecurityCodec.BuildAssignDescription((byte)c.Num("group_u8"), c.Num("description_id_u32")));
                    break;

                case "unassign_description":
                    VectorChecks.AssertBuilt(c, SecurityCodec.BuildUnassignDescription((byte)c.Num("group_u8"), c.Num("description_id_u32")));
                    break;

                case "edit_description":
                    VectorChecks.AssertBuilt(c, SecurityCodec.BuildEditDescription(c.Num("description_id_u32"), c.Str("description")));
                    break;

                case "query_users":
                    VectorChecks.AssertBuilt(c, SecurityCodec.BuildQueryUsers(c.Str("query")));
                    break;

                case "add_user":
                    VectorChecks.AssertBuilt(c, SecurityCodec.BuildAddUser(c.Bytes("record")));
                    break;

                case "delete_user":
                    VectorChecks.AssertBuilt(c, SecurityCodec.BuildDeleteUser(c.Num("user_id_u32")));
                    break;

                case "change_user":
                    VectorChecks.AssertBuilt(c, SecurityCodec.BuildChangeUser(c.Bytes("record")));
                    break;

                case "raw_result":
                    bool rawOk;
                    RawResult? raw;
                    string? rawError;
                    switch (c.Raw("message"))
                    {
                        case "add_description":
                            rawOk = SecurityCodec.TryParseAddDescriptionResult(VectorChecks.PacketOf(c), out raw, out rawError);
                            break;
                        case "delete_description":
                            rawOk = SecurityCodec.TryParseDeleteDescriptionResult(VectorChecks.PacketOf(c), out raw, out rawError);
                            break;
                        case "assign_description":
                            rawOk = SecurityCodec.TryParseAssignDescriptionResult(VectorChecks.PacketOf(c), out raw, out rawError);
                            break;
                        case "unassign_description":
                            rawOk = SecurityCodec.TryParseUnassignDescriptionResult(VectorChecks.PacketOf(c), out raw, out rawError);
                            break;
                        case "edit_description":
                            rawOk = SecurityCodec.TryParseEditDescriptionResult(VectorChecks.PacketOf(c), out raw, out rawError);
                            break;
                        default:
                            throw new Xunit.Sdk.XunitException("unknown message " + c.Raw("message"));
                    }
                    if (VectorChecks.AssertDecoded(c, rawOk))
                    {
                        Assert.Null(rawError);
                        Assert.Equal(c.Bytes("body_hex"), raw!.Body);
                    }
                    else
                    {
                        Assert.NotNull(rawError);
                    }
                    break;

                case "description_refreshed":
                    bool refreshOk = SecurityCodec.TryParseDescriptionRefreshed(VectorChecks.PacketOf(c), out DescriptionRefreshed? refresh, out string? refreshError);
                    if (VectorChecks.AssertDecoded(c, refreshOk))
                    {
                        Assert.Null(refreshError);
                        Assert.Equal(c.Dec("body_size"), refresh!.BodySize);
                    }
                    else
                    {
                        Assert.NotNull(refreshError);
                    }
                    break;

                case "user_list":
                    bool listOk = SecurityCodec.TryParseUserList(VectorChecks.PacketOf(c), out UserListResult? list, out string? listError);
                    if (VectorChecks.AssertDecoded(c, listOk))
                    {
                        Assert.Null(listError);
                        Assert.Equal(c.Num("result_u8"), (uint)list!.Result);
                        Assert.Equal(c.Num("error_code_u8"), (uint)list.ErrorCode);
                        Assert.Equal(c.Dec("rows"), list.Records.Count);
                        for (int i = 0; i < list.Records.Count; i++)
                        {
                            string p = "r" + i + "_";
                            UserRecord record = list.Records[i];
                            Assert.Equal(c.Num(p + "jid_u32"), record.Id);
                            Assert.Equal(c.Bytes(p + "user_id"), record.UserId);
                            Assert.Equal(c.Bytes(p + "password"), record.PasswordHash);
                            Assert.Equal(c.Bytes(p + "name"), record.Name);
                            Assert.Equal(c.Bytes(p + "org"), record.Organization);
                            Assert.Equal(c.Bytes(p + "role"), record.Role);
                            Assert.Equal(c.Bytes(p + "ip"), record.Ip);
                            Assert.Equal(c.Num(p + "primary_u8"), (uint)record.PrimarySecurity);
                            Assert.Equal(c.Num(p + "content_u8"), (uint)record.ContentSecurity);
                        }
                    }
                    else
                    {
                        Assert.NotNull(listError);
                    }
                    break;

                case "record_text":
                    UserRecord textRecord = new UserRecord(c.Bytes("record"));
                    Assert.Equal(c.Bytes("text"), textRecord.Text((int)c.Num("offset_u32"), (int)c.Num("width_u32")));
                    break;

                case "account_result":
                    bool accountOk;
                    AccountResult? account;
                    string? accountError;
                    switch (c.Raw("message"))
                    {
                        case "add_user":
                            accountOk = SecurityCodec.TryParseAddUserResult(VectorChecks.PacketOf(c), out account, out accountError);
                            break;
                        case "delete_user":
                            accountOk = SecurityCodec.TryParseDeleteUserResult(VectorChecks.PacketOf(c), out account, out accountError);
                            break;
                        case "change_user":
                            accountOk = SecurityCodec.TryParseChangeUserResult(VectorChecks.PacketOf(c), out account, out accountError);
                            break;
                        default:
                            throw new Xunit.Sdk.XunitException("unknown message " + c.Raw("message"));
                    }
                    if (VectorChecks.AssertDecoded(c, accountOk))
                    {
                        Assert.Null(accountError);
                        Assert.Equal(c.Num("result_u8"), (uint)account!.Result);
                        Assert.Equal(c.Num("error_code_u8"), (uint)account.ErrorCode);
                        Assert.Equal(c.Flag("failed"), account.IsFailed);
                    }
                    else
                    {
                        Assert.NotNull(accountError);
                    }
                    break;

                case "constant":
                    Assert.Equal(c.Num("value_u32"), Constant(c.Raw("name")));
                    break;

                default:
                    throw new Xunit.Sdk.XunitException("unknown kind " + c.Raw("kind"));
            }
        }

        [Fact]
        public void TheUserRecordIsCopiedIntoThePacket()
        {
            byte[] record = new byte[SecurityCodec.UserRecordSize];
            record[0] = 7;
            Silkroad.Net.Packet add = SecurityCodec.BuildAddUser(record);
            Silkroad.Net.Packet change = SecurityCodec.BuildChangeUser(record);
            Array.Clear(record, 0, record.Length);   // a caller wipes the password hash
            Assert.Equal(7, add.Body[0]);
            Assert.Equal(7, change.Body[0]);
        }

        private static uint Constant(string name)
        {
            switch (name)
            {
                case "op_add_description": return SecurityCodec.OpAddDescription;
                case "op_delete_description": return SecurityCodec.OpDeleteDescription;
                case "op_assign_description": return SecurityCodec.OpAssignDescription;
                case "op_unassign_description": return SecurityCodec.OpUnassignDescription;
                case "op_edit_description": return SecurityCodec.OpEditDescription;
                case "op_query_users": return SecurityCodec.OpQueryUsers;
                case "op_add_user": return SecurityCodec.OpAddUser;
                case "op_delete_user": return SecurityCodec.OpDeleteUser;
                case "op_change_user": return SecurityCodec.OpChangeUser;
                case "op_add_description_result": return SecurityCodec.OpAddDescriptionResult;
                case "op_delete_description_result": return SecurityCodec.OpDeleteDescriptionResult;
                case "op_assign_description_result": return SecurityCodec.OpAssignDescriptionResult;
                case "op_unassign_description_result": return SecurityCodec.OpUnassignDescriptionResult;
                case "op_edit_description_result": return SecurityCodec.OpEditDescriptionResult;
                case "op_description_refreshed": return SecurityCodec.OpDescriptionRefreshed;
                case "op_user_list": return SecurityCodec.OpUserList;
                case "op_add_user_result": return SecurityCodec.OpAddUserResult;
                case "op_delete_user_result": return SecurityCodec.OpDeleteUserResult;
                case "op_change_user_result": return SecurityCodec.OpChangeUserResult;
                case "result_failure": return SecurityCodec.ResultFailure;
                case "user_record_size": return (uint)SecurityCodec.UserRecordSize;
                case "record_jid": return (uint)SecurityCodec.RecordJid;
                case "record_user_id": return (uint)SecurityCodec.RecordUserId;
                case "record_password": return (uint)SecurityCodec.RecordPassword;
                case "record_name": return (uint)SecurityCodec.RecordName;
                case "record_security_string1": return (uint)SecurityCodec.RecordSecurityString1;
                case "record_security_string2": return (uint)SecurityCodec.RecordSecurityString2;
                case "record_organization": return (uint)SecurityCodec.RecordOrganization;
                case "record_role": return (uint)SecurityCodec.RecordRole;
                case "record_primary_security": return (uint)SecurityCodec.RecordPrimarySecurity;
                case "record_content_security": return (uint)SecurityCodec.RecordContentSecurity;
                case "record_ip": return (uint)SecurityCodec.RecordIp;
                case "max_description_name": return (uint)SecurityCodec.MaxDescriptionName;
                case "max_description_text": return (uint)SecurityCodec.MaxDescriptionText;
                case "max_query_text": return (uint)SecurityCodec.MaxQueryText;
                default: throw new Xunit.Sdk.XunitException("unknown constant " + name);
            }
        }
    }
}
