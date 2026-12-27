using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Tasks;
using dnlib.DotNet;
using dnlib.PE;
using ExtremeDumper.Logging;
using NativeSharp;

namespace ExtremeDumper.Dumping;

sealed unsafe class NormalDumper : DumperBase {
	public NormalDumper(uint processId) : base(processId) {
	}

	[HandleProcessCorruptedStateExceptions]
	public override bool DumpModule(nuint moduleHandle, ImageLayout imageLayout, string filePath) {
		try {
			var peImage = PEImageDumper.Dump(process, moduleHandle, ref imageLayout, out var missingRanges);
			if (peImage is null)
				return false;

			peImage = PEImageDumper.ConvertImageLayout(peImage, imageLayout, ImageLayout.File);
			File.WriteAllBytes(filePath, peImage);
			if (missingRanges.Count != 0)
				Logger.Warning($"The dump is incomplete, unreadable memory was filled with zeros: {PEImageDumper.FormatRanges(moduleHandle, missingRanges)}");
			return true;
		}
		catch (Exception ex) {
			Logger.Exception(ex);
			return false;
		}
	}

	public override int DumpProcess(string directoryPath) {
		int count = 0;
		var records = new List<object>();
		var foundImages = new ConcurrentBag<(ulong Start, ulong End)>();
		var foundMetadata = new ConcurrentBag<(nuint Region, int RegionSize, int Offset)>();
		var originalFileCache = new ConcurrentDictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
		Parallel.ForEach(process.EnumeratePageInfos(), pageInfo => {
			if (!IsValidPage(pageInfo))
				return;
			var page = new byte[Math.Min((int)pageInfo.Size, 0x40000000)];
			// 0x40000000 bytes = 1 giga bytes
			if (!process.TryReadBytes(pageInfo.Address, page))
				return;

			for (int i = 0; i < page.Length - 0x200; i++) {
				fixed (byte* p = page) {
					if ((i & 3) == 0 && *(uint*)(p + i) == PEHeaderRebuilder.MetadataSignature && *(uint*)(p + i + 12) is > 0 and <= 255)
						foundMetadata.Add(((nuint)pageInfo.Address, page.Length, i));
					if (!MaybePEImage(p + i, page.Length - i))
						continue;
				}

				var imageLayout = i == 0 ? GetProbableImageLayout(page) : ImageLayout.File;
				nuint address = (nuint)pageInfo.Address + (uint)i;
				var peImage = DumpDotNetModule(process, address, imageLayout, out var fileName, out var missingRanges);
				if (peImage is null && i == 0) {
					// 也许判断有误，尝试一下另一种格式。如果不是页面起始位置，必须是文件布局。
					imageLayout = imageLayout == ImageLayout.File ? ImageLayout.Memory : ImageLayout.File;
					peImage = DumpDotNetModule(process, address, imageLayout, out fileName, out missingRanges);
				}

				if (peImage is null)
					continue;

				foundImages.Add(GetImageRange(address, peImage, imageLayout));
				Save(address, peImage, fileName, imageLayout, missingRanges, null);
			}
		});

		// Metadata outside of all found images belongs to an image without a usable PE header
		foreach (var (regionAddress, regionSize, offset) in foundMetadata.OrderBy(t => (ulong)t.Region + (uint)t.Offset)) {
			ulong metadataAddress = (ulong)regionAddress + (uint)offset;
			if (foundImages.Any(t => t.Start <= metadataAddress && metadataAddress < t.End))
				continue;
			var region = new byte[regionSize];
			if (!process.TryReadBytes((void*)regionAddress, region))
				continue;

			foreach (var (address, imageLayout, corOffset, corRVA) in PEHeaderRebuilder.FindImages(regionAddress, region, offset)) {
				var header = PEHeaderRebuilder.GetHeader(process, address, imageLayout, corOffset, corRVA, out var repaired);
				if (header is null)
					continue;
				var peImage = DumpDotNetModule(process, address, imageLayout, out var fileName, out var missingRanges, header);
				if (peImage is null)
					continue;

				foundImages.Add(GetImageRange(address, peImage, imageLayout));
				Save(address, peImage, fileName, imageLayout, missingRanges, repaired);
				break;
			}
		}
		GC.Collect();
		WriteRecords(directoryPath, records);
		return count;

		void Save(nuint address, byte[] peImage, string fileName, ImageLayout imageLayout, List<(uint Offset, uint Size)> missingRanges, string? repaired) {
			try {
				if (BuiltInAssemblyHelper.IsBuiltInAssembly(peImage))
					return;
			}
			catch {
				return;
			}

			Logger.Info($"Found assembly '{fileName}' at {Formatter.FormatHex(address)} and image layout is {imageLayout}");
			if (repaired is not null)
				Logger.Warning($"The PE header of '{fileName}' was damaged and has been repaired: {repaired}");

			if (missingRanges.Count != 0) {
				Logger.Warning($"Assembly '{fileName}' is incomplete, unreadable memory was filled with zeros: {PEImageDumper.FormatRanges(address, missingRanges)}");
				fileName = Path.GetFileNameWithoutExtension(fileName) + ".partial" + Path.GetExtension(fileName);
			}
			fileName = EnsureValidFileName(fileName);
			try {
				lock (originalFileCache) {
					// Assemblies with the same name can be found on several threads at once
					if (IsSameFile(directoryPath, fileName, peImage, originalFileCache))
						return;

					fileName = EnsureNoRepeatFileName(directoryPath, fileName);
					var filePath = Path.Combine(directoryPath, fileName);
					File.WriteAllBytes(filePath, peImage);
					count++;
					records.Add(new {
						name = fileName,
						sha256 = GetSHA256(peImage),
						size = peImage.Length,
						address = Formatter.FormatHex(address),
						layout = imageLayout.ToString(),
						isComplete = missingRanges.Count == 0,
						repaired
					});
				}
			}
			catch (Exception ex) {
				// One assembly that can't be saved must not stop the others
				Logger.Error($"Can't save assembly '{fileName}' at {Formatter.FormatHex(address)}");
				Logger.Exception(ex);
			}
		}
	}

	static (ulong Start, ulong End) GetImageRange(nuint address, byte[] peImage, ImageLayout imageLayout) {
		return (address, (ulong)address + PEImageDumper.GetImageSize(peImage, imageLayout));
	}

	/// <summary>
	/// Tell where every file comes from, so that dumps can be identified and compared later
	/// </summary>
	void WriteRecords(string directoryPath, List<object> records) {
		try {
			var json = JsonSerializer.Serialize(new { processId = process.Id, time = DateTimeOffset.Now, files = records }, new JsonSerializerOptions { WriteIndented = true });
			File.WriteAllText(Path.Combine(directoryPath, EnsureNoRepeatFileName(directoryPath, "dump.json")), json);
		}
		catch (Exception ex) {
			Logger.Error("Can't save dump.json");
			Logger.Exception(ex);
		}
	}

	static string GetSHA256(byte[] data) {
		using var sha256 = SHA256.Create();
		return BitConverter.ToString(sha256.ComputeHash(data)).Replace("-", string.Empty);
	}

	static bool IsValidPage(PageInfo pageInfo) {
		return pageInfo.Protection != 0 && (pageInfo.Protection & MemoryProtection.NoAccess) == 0 && (ulong)pageInfo.Size <= int.MaxValue;
	}

	[HandleProcessCorruptedStateExceptions]
	static bool MaybePEImage(byte* p, int size) {
		try {
			byte* pEnd = p + size;

			if (*(ushort*)p != 0x5A4D)
				return false;

			ushort ntHeadersOffset = *(ushort*)(p + 0x3C);
			p += ntHeadersOffset;
			if (p > pEnd - 4)
				return false;
			if (*(uint*)p != 0x00004550)
				return false;
			p += 0x04;
			// NT headers Signature

			if (p + 0x10 > pEnd - 2)
				return false;
			if (*(ushort*)(p + 0x10) == 0)
				return false;
			p += 0x14;
			// File header SizeOfOptionalHeader

			if (p > pEnd - 2)
				return false;
			if (*(ushort*)p != 0x010B && *(ushort*)p != 0x020B)
				return false;
			// Optional header Magic

			return true;
		}
		catch {
			return false;
		}
	}

	[HandleProcessCorruptedStateExceptions]
	static ImageLayout GetProbableImageLayout(byte[] firstPage) {
		try {
			uint imageSize = PEImageDumper.GetImageSize(firstPage, ImageLayout.File);
			// 获取文件格式大小
			var imageLayout = imageSize >= (uint)firstPage.Length ? ImageLayout.Memory : ImageLayout.File;
			// 如果文件格式大小大于页面大小，说明在内存中是内存格式的，反之为文件格式
			// 这种判断不准确，如果文件文件大小小于最小页面大小，判断会出错
			return imageLayout;
		}
		catch {
			return ImageLayout.Memory;
		}
	}

	[HandleProcessCorruptedStateExceptions]
	static byte[]? DumpDotNetModule(NativeProcess process, nuint address, ImageLayout imageLayout, out string fileName, out List<(uint Offset, uint Size)> missingRanges, byte[]? newHeader = null) {
		fileName = string.Empty;
		missingRanges = new List<(uint Offset, uint Size)>();
		try {
			var data = PEImageDumper.Dump(process, address, ref imageLayout, out missingRanges, newHeader);
			if (data is null)
				return null;

			data = PEImageDumper.ConvertImageLayout(data, imageLayout, ImageLayout.File);
			using var peImage = new PEImage(data, true);
			// 确保为有效PE文件
			if (peImage.ImageNTHeaders.OptionalHeader.DataDirectories[14].VirtualAddress == 0)
				return null;
			try {
				using var moduleDef = ModuleDefMD.Load(peImage);
				// 再次验证是否为.NET程序集
				if (moduleDef is null)
					return null;
				if (moduleDef.Assembly is not null ? moduleDef.Assembly.Name.Length == 0 : moduleDef.Name.Length == 0)
					return null;
				if (string.IsNullOrEmpty(fileName))
					fileName = moduleDef.Assembly is not null ? (moduleDef.Assembly.Name + (moduleDef.EntryPoint is null ? ".dll" : ".exe")) : moduleDef.Name;
			}
			catch {
				return null;
			}
			if (string.IsNullOrEmpty(fileName))
				fileName = Formatter.FormatHex(address);
			return data;
		}
		catch {
			return null;
		}
	}
}
