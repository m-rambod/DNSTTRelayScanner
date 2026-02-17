using System.Text.Json.Serialization;

namespace DNSTTRelayScanner.Models;

public class DnsResult
{
    [JsonPropertyName("ip")]
    public string Ip { get; set; } = "";

    //[JsonPropertyName("type")]
    //public string Type { get; set; } = "";

    [JsonPropertyName("rttMs")]
    public double RttMs { get; set; }
}