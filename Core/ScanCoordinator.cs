using DNSTTRelayScanner.Cli;
using DNSTTRelayScanner.Models;
using DNSTTRelayScanner.Services;
using System.Text.Json;

namespace DNSTTRelayScanner.Core;

internal sealed class ScanCoordinator(CliOptions options)
{
    private const int DefaultTimeoutMs = 1200;
    private readonly DnsProbeService _probeService = new(
            options.Domain,
            options.RecordType,
            options.UseRandomSubdomain,
            DefaultTimeoutMs);
    private readonly SemaphoreSlim _qpsLimiter = new(200, 200);
    private readonly Lock _consoleLock = new();
    private readonly Lock _fileLock = new();

    private StreamWriter? _tempWriter;
    private string _tempFilePath = string.Empty;
    private string _finalFilePath = string.Empty;
    private long _totalIps;
    private long _processedIps;
    private long _foundGoodDns;

    public async Task RunAsync()
    {
        PrepareOutput();

        var ipSource = DnsProbeService.LoadIpsLazy(options.InputFile);
        _totalIps = DnsProbeService.EstimateTotalIps(options.InputFile);

        Console.WriteLine($"IPs to scan: {_totalIps}");
        Console.WriteLine($"Threads: {options.Threads}, DNS Type: {options.RecordType}");
        Console.WriteLine();

        var parallelOptions = new ParallelOptions
        {
            MaxDegreeOfParallelism = options.Threads
        };

        await Parallel.ForEachAsync(ipSource, parallelOptions, async (ip, token) =>
        {
            await _qpsLimiter.WaitAsync(token);
            try
            {
                var dnsResult = await _probeService.CheckDnsAsync(ip);
                if (dnsResult != null)
                {
                    var internetCheck = await InternetAccessChecker.CheckInternetAccessAsync(ip);
                    if (internetCheck.HasInternet)
                    {
                        WriteIncremental(dnsResult);
                        Interlocked.Increment(ref _foundGoodDns);
                    }
                }
            }
            finally
            {
                _qpsLimiter.Release();
            }

            Interlocked.Increment(ref _processedIps);
            UpdateUi();
        });

        _tempWriter?.Dispose();

        if (_foundGoodDns > 0)
        {
            SortAndSaveFinal();
        }
        else if (!string.IsNullOrEmpty(_tempFilePath))
        {
            File.Delete(_tempFilePath);
        }

        Console.WriteLine();
        Console.WriteLine("Scan finished!");
        Console.WriteLine($"Good DNS found: {_foundGoodDns}");
        Console.WriteLine($"Saved to: {_finalFilePath}");
    }

    private void PrepareOutput()
    {
        var resultDir = Path.Combine(AppContext.BaseDirectory, "result");
        Directory.CreateDirectory(resultDir);

        _finalFilePath = Path.Combine(resultDir, $"{DateTime.Now:yyyyMMdd-HHmmss}.jsonl");
        _tempFilePath = Path.Combine(resultDir, $"{Guid.NewGuid()}.tmp");

        _tempWriter = new StreamWriter(new FileStream(
            _tempFilePath,
            FileMode.Create,
            FileAccess.Write,
            FileShare.Read))
        {
            AutoFlush = true
        };
    }

    private void WriteIncremental(DnsResult result)
    {
        var json = JsonSerializer.Serialize(result);

        lock (_fileLock)
        {
            _tempWriter!.WriteLine(json);
        }
    }

    private void SortAndSaveFinal()
    {
        var results = new List<DnsResult>();

        foreach (var line in File.ReadLines(_tempFilePath))
        {
            if (string.IsNullOrWhiteSpace(line)) continue;

            try
            {
                var item = JsonSerializer.Deserialize<DnsResult>(line);
                if (item != null && !string.IsNullOrEmpty(item.Ip))
                {
                    results.Add(item);
                }
            }
            catch
            {
                // Ignore malformed lines
            }
        }

        results.Sort((a, b) => a.RttMs.CompareTo(b.RttMs));

        using (var writer = new StreamWriter(_finalFilePath))
        {
            foreach (var item in results)
            {
                writer.WriteLine(JsonSerializer.Serialize(item));
            }
        }

        try { File.Delete(_tempFilePath); } catch { }
    }

    private void UpdateUi()
    {
        lock (_consoleLock)
        {
            int width = Console.WindowWidth - 85;
            if (width < 10) width = 10;

            double pct = _totalIps == 0
                ? 0
                : (double)_processedIps / _totalIps * 100;

            int done = (int)(pct / 100 * width);

            Console.CursorLeft = 0;
            Console.Write(
                $"Progress: [{new string('=', done)}>{new string('-', width - done)}] " +
                $"{pct:F2}% ({_processedIps}/{_totalIps}) | Found: {_foundGoodDns}"
            );
        }
    }
}