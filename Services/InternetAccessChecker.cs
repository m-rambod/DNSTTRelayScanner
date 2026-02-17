using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using DNSTTRelayScanner.Models;

namespace DNSTTRelayScanner.Services;

public static class InternetAccessChecker
{
    private const int TimeoutMs = 2000;

    public static async Task<InternetCheckResult> CheckInternetAccessAsync(IPAddress dnsServer)
    {
        var result = new InternetCheckResult
        {
            DnsServer = dnsServer.ToString(),
            HasInternet = false
        };

        var sw = Stopwatch.StartNew();

        try
        {
            var (Success, ResolverIp) = await QueryWhoamiCloudflare(dnsServer);

            if (Success && !string.IsNullOrEmpty(ResolverIp))
            {
                sw.Stop();
                result.HasInternet = true;
                result.RttMs = sw.Elapsed.TotalMilliseconds;
                result.ResolverIp = ResolverIp;
                result.Method = "whoami.cloudflare";
                return result;
            }

            var googleResult = await QueryGoogleMyAddr(dnsServer);

            if (googleResult.Success)
            {
                sw.Stop();
                result.HasInternet = true;
                result.RttMs = sw.Elapsed.TotalMilliseconds;
                result.ResolverIp = googleResult.ResolverIp;
                result.Method = "o-o.myaddr.google";
                return result;
            }

            var randomResult = await QueryRandomSubdomain(dnsServer);

            if (randomResult)
            {
                sw.Stop();
                result.HasInternet = true;
                result.RttMs = sw.Elapsed.TotalMilliseconds;
                result.Method = "random-subdomain";
                return result;
            }
        }
        catch
        {
            // خطا = بدون اینترنت
        }

        sw.Stop();
        result.RttMs = sw.Elapsed.TotalMilliseconds;
        return result;
    }

    private static async Task<(bool Success, string? ResolverIp)> QueryWhoamiCloudflare(IPAddress server)
    {
        try
        {
            var packet = BuildDnsPacket("whoami.cloudflare", DnsRecordType.TXT);
            var response = await SendDnsQuery(server, packet);

            if (response == null || response.Length < 12)
                return (false, null);

            bool isResponse = (response[2] & 0x80) != 0;
            int rcode = response[3] & 0x0F;

            if (!isResponse || rcode != 0)
                return (false, null);

            var txtData = ExtractTxtRecord(response);

            if (!string.IsNullOrEmpty(txtData) && txtData.Contains("ip="))
            {
                var ip = txtData.Replace("ip=", "").Trim();
                return (true, ip);
            }

            return (false, null);
        }
        catch
        {
            return (false, null);
        }
    }

    private static async Task<(bool Success, string? ResolverIp)> QueryGoogleMyAddr(IPAddress server)
    {
        try
        {
            var packet = BuildDnsPacket("o-o.myaddr.l.google.com", DnsRecordType.TXT);
            var response = await SendDnsQuery(server, packet);

            if (response == null || response.Length < 12)
                return (false, null);

            bool isResponse = (response[2] & 0x80) != 0;
            int rcode = response[3] & 0x0F;

            if (!isResponse || rcode != 0)
                return (false, null);

            var txtData = ExtractTxtRecord(response);

            if (!string.IsNullOrEmpty(txtData) && txtData.Contains("edns"))
            {
                return (true, txtData);
            }

            if (!string.IsNullOrEmpty(txtData))
            {
                return (true, txtData);
            }

            return (false, null);
        }
        catch
        {
            return (false, null);
        }
    }

    private static async Task<bool> QueryRandomSubdomain(IPAddress server)
    {
        try
        {
            var randomDomain = $"{RandomString(16)}.cloudflare.com";
            var packet = BuildDnsPacket(randomDomain, DnsRecordType.A);
            var response = await SendDnsQuery(server, packet);

            if (response == null || response.Length < 12)
                return false;

            bool isResponse = (response[2] & 0x80) != 0;
            int rcode = response[3] & 0x0F;

            if (isResponse && (rcode == 0 || rcode == 3))
            {
                int nsCount = (response[8] << 8) | response[9];
                return nsCount > 0 || rcode == 3;
            }

            return false;
        }
        catch
        {
            return false;
        }
    }

    private static async Task<byte[]?> SendDnsQuery(IPAddress server, byte[] packet)
    {
        using var udp = new UdpClient();
        udp.Client.ReceiveTimeout = TimeoutMs;

        try
        {
            await udp.SendAsync(packet, packet.Length, new IPEndPoint(server, 53));

            using var cts = new CancellationTokenSource(TimeoutMs);
            var receiveTask = udp.ReceiveAsync(cts.Token);

            var result = await receiveTask;
            return result.Buffer;
        }
        catch
        {
            return null;
        }
    }

    private static byte[] BuildDnsPacket(string domain, DnsRecordType type)
    {
        var packet = new List<byte>
        {
            (byte)Random.Shared.Next(256),
            (byte)Random.Shared.Next(256),
            0x01, 0x00,
            0x00, 0x01,
            0x00, 0x00,
            0x00, 0x00,
            0x00, 0x00
        };

        foreach (var label in domain.Split('.'))
        {
            packet.Add((byte)label.Length);
            packet.AddRange(Encoding.ASCII.GetBytes(label));
        }
        packet.Add(0x00);

        ushort qtype = (ushort)type;
        packet.Add((byte)(qtype >> 8));
        packet.Add((byte)qtype);
        packet.Add(0x00);
        packet.Add(0x01);

        return [.. packet];
    }

    private static string? ExtractTxtRecord(byte[] response)
    {
        try
        {
            int offset = 12;

            while (offset < response.Length && response[offset] != 0)
            {
                if ((response[offset] & 0xC0) == 0xC0)
                {
                    offset += 2;
                    break;
                }
                offset += response[offset] + 1;
            }

            if (response[offset] == 0) offset++;
            offset += 4;

            int anCount = (response[4] << 8) | response[5];

            if (anCount == 0) return null;

            if ((response[offset] & 0xC0) == 0xC0)
            {
                offset += 2;
            }
            else
            {
                while (offset < response.Length && response[offset] != 0)
                    offset += response[offset] + 1;
                offset++;
            }

            offset += 8;

            int rdLength = (response[offset] << 8) | response[offset + 1];
            offset += 2;

            if (offset < response.Length && rdLength > 0)
            {
                int txtLen = response[offset];
                offset++;

                if (offset + txtLen <= response.Length)
                {
                    return Encoding.ASCII.GetString(response, offset, txtLen);
                }
            }

            return null;
        }
        catch
        {
            return null;
        }
    }

    private static string RandomString(int length)
    {
        const string chars = "abcdefghijklmnopqrstuvwxyz0123456789";
        var sb = new StringBuilder(length);
        for (int i = 0; i < length; i++)
            sb.Append(chars[Random.Shared.Next(chars.Length)]);
        return sb.ToString();
    }

    private enum DnsRecordType : ushort
    {
        A = 1,
        TXT = 16,
        AAAA = 28
    }
}