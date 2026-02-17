using DNSTTRelayScanner.Cli;
using DNSTTRelayScanner.Core;

namespace DNSTTRelayScanner;

internal class Program
{
    static async Task Main(string[] args)
    {
        if (!CliOptions.TryParse(args, out var options))
        {
            CliOptions.ShowHelp();
            return;
        }

        var coordinator = new ScanCoordinator(options);
        await coordinator.RunAsync();
    }
}