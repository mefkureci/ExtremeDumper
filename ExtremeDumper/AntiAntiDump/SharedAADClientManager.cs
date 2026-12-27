using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using ExtremeDumper.Diagnostics;
using ExtremeDumper.Injecting;

namespace ExtremeDumper.AntiAntiDump;

static class SharedAADClientManager {
	static readonly Dictionary<uint, List<AADClients>> cache = new();
	static readonly Dictionary<uint, List<AADClients>> waitCache = new();
	static readonly object lockObj = new();

	public static List<AADClients> GetAADClients(uint processId) {
		return GetAADClients(processId, 1000);
	}

	public static List<AADClients> GetAADClients(uint processId, int timeout) {
		lock (lockObj)
			return GetAADClients_NoLock(cache, processId, timeout);
	}

	/// <summary>
	/// Second connection for calls which block for a long time, so that <see cref="GetAADClients(uint)"/> stays usable meanwhile
	/// </summary>
	public static List<AADClients> GetWaitClients(uint processId) {
		lock (lockObj)
			return GetAADClients_NoLock(waitCache, processId, 1000);
	}

	static List<AADClients> GetAADClients_NoLock(Dictionary<uint, List<AADClients>> cache, uint processId, int timeout) {
		if (cache.TryGetValue(processId, out var clients)) {
			if (clients.First().First().IsConnected) {
				Debug2.Assert(clients.All(t => t.All(t => t.IsConnected)));
				return clients;
			}
			cache.Remove(processId);
			// process already exited, remove it from cache
		}

		var processInfo = DefaultProcessesProvider.GetProcessInfo(processId);
		if (processInfo is null)
			throw new InvalidOperationException("Can't get process info");
		if (processInfo is not DotNetProcessInfo dotNetProcessInfo)
			throw new InvalidOperationException("Target process is not a valid .NET process");

		clients = new List<AADClients>();
		if (dotNetProcessInfo.HasCLR2)
			clients.Add(SetupAADClients(processId, timeout, InjectionClrVersion.V2));
		if (dotNetProcessInfo.HasCLR4)
			clients.Add(SetupAADClients(processId, timeout, InjectionClrVersion.V4));
		if (clients.Count == 0) {
			// Don't cache an empty list: the next call would crash on First() instead of repeating this message
			if (dotNetProcessInfo.HasCoreCLR)
				throw new NotSupportedException("AntiAntiDump mode doesn't support CoreCLR (.NET Core / .NET 5+) yet");
			throw new InvalidOperationException("No supported CLR (CLR 2.x or 4.x) found in the target process");
		}
		cache.Add(processId, clients);
		return clients;
	}

	static AADClients SetupAADClients(uint processId, int timeout, InjectionClrVersion clrVersion) {
		var mainClient = AADCoreInjector.Inject(processId, clrVersion);
		if (!mainClient.Connect(timeout))
			throw new InvalidOperationException("Can't connect to AADServer.");
		var clients = AADClients.AsMultiDomain(mainClient);
		if (!clients.ConnectAll(timeout))
			throw new InvalidOperationException("Can't connect to AADServer in other application domain.");
		return clients;
	}
}
