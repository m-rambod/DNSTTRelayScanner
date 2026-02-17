using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using DNSTTRelayScanner.Models;

namespace DNSTTRelayScanner.Services;

internal sealed class DnsProbeService(string domain, string dnsType, bool randomSubdomain, int timeoutMs)
{
    private readonly string _domain = domain;
    private readonly string _dnsType = dnsType;
    private readonly bool _randomSubdomain = randomSubdomain;
    private readonly int _timeoutMs = timeoutMs;
    private const int _retries = 2;

    public async Task<DnsResult?> CheckDnsAsync(IPAddress ip)
    {
        string qDomain = _randomSubdomain
            ? $"{RandomString(8)}.{_domain}"
            : _domain;

        double total = 0;
        int ok = 0;

        for (int i = 0; i < _retries; i++)
        {
            var sw = Stopwatch.StartNew();
            bool success = await SendDnsQueryAsync(ip, qDomain);
            sw.Stop();

            if (success)
            {
                total += sw.Elapsed.TotalMilliseconds;
                ok++;
                break;
            }

            await Task.Delay(10);
        }

        if (ok == 0) return null;

        return new DnsResult
        {
            Ip = ip.ToString(),
            //Type = _dnsType,
            RttMs = total / ok
        };
    }

    public static IEnumerable<IPAddress> LoadIpsLazy(string path)
    {
        foreach (var line in File.ReadLines(path))
        {
            var t = line.Trim();
            if (string.IsNullOrEmpty(t)) continue;

            if (t.Contains('/'))
            {
                var p = t.Split('/');
                if (IPAddress.TryParse(p[0], out var baseIp) &&
                    int.TryParse(p[1], out var cidr))
                {
                    foreach (var ip in ExpandCidr(baseIp, cidr))
                        yield return ip;
                }
            }
            else if (IPAddress.TryParse(t, out var ip))
            {
                yield return ip;
            }
        }
    }

    public static long EstimateTotalIps(string path)
    {
        long total = 0;

        foreach (var line in File.ReadLines(path))
        {
            var t = line.Trim();
            if (string.IsNullOrEmpty(t)) continue;

            if (t.Contains('/'))
            {
                var p = t.Split('/');
                if (int.TryParse(p[1], out var cidr))
                    total += (long)Math.Pow(2, 32 - cidr);
            }
            else if (IPAddress.TryParse(t, out _))
            {
                total++;
            }
        }

        return total;
    }

    private async Task<bool> SendDnsQueryAsync(IPAddress server, string domain)
    {
        using var udp = new UdpClient();
        udp.Client.ReceiveTimeout = _timeoutMs;

        try
        {
            var packet = BuildDnsPacket(domain, _dnsType);
            await udp.SendAsync(packet, packet.Length, new IPEndPoint(server, 53));

            var receiveTask = udp.ReceiveAsync();
            var timeout = Task.Delay(_timeoutMs);

            var done = await Task.WhenAny(receiveTask, timeout);
            if (done == timeout) return false;

            var resp = receiveTask.Result.Buffer;
            if (resp.Length < 12) return false;

            bool isResponse = (resp[2] & 0x80) != 0;
            int rcode = resp[3] & 0x0F;

            return isResponse && rcode == 0;
        }
        catch
        {
            return false;
        }
    }

    private static IEnumerable<IPAddress> ExpandCidr(IPAddress ip, int cidr)
    {
        var bytes = ip.GetAddressBytes();
        if (BitConverter.IsLittleEndian) Array.Reverse(bytes);

        uint addr = BitConverter.ToUInt32(bytes, 0);
        uint mask = cidr == 0 ? 0 : uint.MaxValue << (32 - cidr);

        uint start = addr & mask;
        uint end = start | ~mask;

        for (uint i = start; i <= end; i++)
        {
            var b = BitConverter.GetBytes(i);
            if (BitConverter.IsLittleEndian) Array.Reverse(b);
            yield return new IPAddress(b);
        }
    }

    private static byte[] BuildDnsPacket(string domain, string type)
    {
        var packet = new List<byte>
        {
            0xAA,0xBB, 0x01,0x00, 0x00,0x01,
            0x00,0x00, 0x00,0x00, 0x00,0x00
        };

        foreach (var label in domain.Split('.'))
        {
            packet.Add((byte)label.Length);
            packet.AddRange(Encoding.ASCII.GetBytes(label));
        }
        packet.Add(0x00);

        ushort qtype = type.ToUpper() switch
        {
            "A" => 1,
            "AAAA" => 28,
            "NS" => 2,
            "MX" => 15,
            _ => 16
        };

        packet.Add((byte)(qtype >> 8));
        packet.Add((byte)qtype);
        packet.Add(0x00);
        packet.Add(0x01);

        return [.. packet];
    }

    private static string RandomString(int len)
    {
        const string chars = "abcdefghijklmnopqrstuvwxyz0123456789";
        var sb = new StringBuilder(len);
        for (int i = 0; i < len; i++)
            sb.Append(chars[Random.Shared.Next(chars.Length)]);
        return sb.ToString();
    }
}