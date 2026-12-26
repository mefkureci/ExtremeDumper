using System;
using System.IO;
using dnlib.DotNet;
using ExtremeDumper.Injecting;
using ExtremeDumper.Logging;

namespace ExtremeDumper.AntiAntiDump;

static class AADCoreInjector {
	const string PayloadResourceName = "ExtremeDumper.AntiAntiDump.Payload.dll";

	static string dllPath = string.Empty;
	static string moduleName = string.Empty;

	public static string GetAADCoreModuleNameIfLoaded() {
		if (!string.IsNullOrEmpty(dllPath))
			moduleName = Path.GetFileNameWithoutExtension(dllPath);
		return moduleName;
	}

	public static string GetAADCorePath() {
		if (!string.IsNullOrEmpty(dllPath))
			return dllPath;

		var data = GetAADCore(true, out var name);
		dllPath = Path.Combine(Path.GetTempPath(), name);
		File.WriteAllBytes(dllPath, data);
		Logger.Info($"ExtremeDumper.AntiAntiDump.dll has been released to '{dllPath}'");
		return dllPath;
	}

	static byte[] GetAADCore(bool obfuscate, out string fileName) {
		using var module = ModuleDefMD.Load(ReadPayload());
		if (obfuscate) {
			var t = Guid.NewGuid().ToString();
			module.Name = $"{t}.dll";
			module.Assembly.Name = t;
		}
		fileName = $"{module.Assembly.Name}.dll";
		using var stream = new MemoryStream();
		module.Write(stream);
		return stream.ToArray();
	}

	/// <summary>
	/// Always the net35 build, typeof(AADServer).Module can be a .NET 8 assembly that CLR v2/v4 can't load
	/// </summary>
	static byte[] ReadPayload() {
		using var resource = typeof(AADCoreInjector).Assembly.GetManifestResourceStream(PayloadResourceName);
		if (resource is null)
			throw new InvalidOperationException($"Embedded resource '{PayloadResourceName}' is missing.");
		using var stream = new MemoryStream();
		resource.CopyTo(stream);
		return stream.ToArray();
	}

	public static AADClient Inject(uint processId, InjectionClrVersion clrVersion) {
		return Inject(processId, clrVersion, Guid.NewGuid().ToString());
	}

	public static AADClient Inject(uint processId, InjectionClrVersion clrVersion, string pipeName) {
		if (processId == 0)
			throw new ArgumentNullException(nameof(processId));
		if (string.IsNullOrEmpty(pipeName))
			throw new ArgumentException($"'{nameof(pipeName)}' cannot be null or empty.", nameof(pipeName));

		bool b = Injector.InjectManaged(processId, GetAADCorePath(), "ExtremeDumper.AntiAntiDump.Injection", "Main", pipeName, clrVersion);
		if (!b)
			throw new InvalidOperationException("Can't inject ExtremeDumper.AntiAntiDump.dll to target process.");
		Logger.Info($"ExtremeDumper.AntiAntiDump.dll has been injected into process {processId} and clr version is {clrVersion}");

		var client = AADClient.Create(pipeName);
		if (client is null)
			throw new InvalidOperationException($"Can't create {nameof(AADClient)}.");
		Logger.Info($"Create {nameof(AADClient)} of process {processId} successfully and clr version is {clrVersion}");

		return client;
	}
}
