namespace DNSTTRelayScanner.Models;

public class InternetCheckResult
{
    public string DnsServer { get; set; } = "";
    public bool HasInternet { get; set; }
    public double RttMs { get; set; }
    public string? ResolverIp { get; set; }
    public string? Method { get; set; }
}