using System;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Reflection;

namespace ExtremeDumper.AntiAntiDump.Handlers;

/// <summary>
/// COR20 header fields the runtime still knows after the header was erased, 0 if unknown
/// </summary>
public sealed class CorInfo : ISerializable {
	public uint EntryPointToken;
	public uint Flags;

	bool ISerializable.Serialize(Stream destination) => SimpleSerializer.Write(destination, this);

	bool ISerializable.Deserialize(Stream source) => SimpleSerializer.Read(source, this);
}

sealed class GetCorInfoHandler : ICommandHandler {
	public AADCommand Command => AADCommand.GetCorInfo;

	public Type ParametersType => typeof(ModuleInfo);

	public Type ResultType => typeof(CorInfo);

	public bool Execute(ISerializable parameters_, [NotNullWhen(true)] out ISerializable? result_) {
		result_ = null;
		if (parameters_ is not ModuleInfo parameters)
			return false;

		var module = FindModule(parameters);
		if (module is null)
			return false;

		var info = new CorInfo();
		try {
			var entryPoint = module.Assembly.EntryPoint;
			if (entryPoint is not null && entryPoint.Module == module)
				info.EntryPointToken = (uint)entryPoint.MetadataToken;
		}
		catch {
		}
		try {
			module.GetPEKind(out var peKind, out _);
			if ((peKind & PortableExecutableKinds.ILOnly) != 0)
				info.Flags |= 0x1;
			if ((peKind & PortableExecutableKinds.Required32Bit) != 0)
				info.Flags |= 0x2;
		}
		catch {
		}
		result_ = info;
		return true;
	}

	static Module? FindModule(ModuleInfo moduleInfo) {
		var domain = AppDomain.CurrentDomain;
		if (domain.Id != moduleInfo.DomainId)
			return null;

		foreach (var assembly in domain.GetAssemblies()) {
			if (assembly.GetName().Name != moduleInfo.AssemblyName)
				continue;

			foreach (var module in assembly.GetLoadedModules()) {
				if (module.ScopeName == moduleInfo.Name)
					return module;
			}
		}
		return null;
	}
}
