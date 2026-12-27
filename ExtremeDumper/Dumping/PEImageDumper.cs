using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using dnlib.PE;
using ExtremeDumper.Logging;
using NativeSharp;

namespace ExtremeDumper.Dumping;

static unsafe class PEImageDumper {
	/// <summary>
	/// The headers come from the target process, a damaged size must not exhaust the memory of the analysis machine
	/// </summary>
	const uint MaxImageSize = 0x20000000;
	const uint MaxHeaderSize = 0x100000;
	const uint PageSize = 0x1000;

	/// <summary>
	/// 直接从内存中复制模块，不执行格式转换操作
	/// </summary>
	/// <param name="processId"></param>
	/// <param name="address"></param>
	/// <param name="imageLayout"></param>
	/// <returns></returns>
	public static byte[]? Dump(uint processId, nuint address, ref ImageLayout imageLayout, byte[]? newHeader = null) {
		if (processId == 0)
			throw new ArgumentNullException(nameof(processId));
		if (address == 0)
			throw new ArgumentNullException(nameof(address));

		using var process = NativeProcess.Open(processId);
		var peImage = Dump(process, address, ref imageLayout, out var missingRanges, newHeader);
		if (missingRanges.Count != 0)
			Logger.Warning($"Module at {Formatter.FormatHex(address)} is incomplete, unreadable memory was filled with zeros: {FormatRanges(address, missingRanges)}");
		return peImage;
	}

	/// <summary>
	/// 直接从内存中复制模块，不执行格式转换操作
	/// </summary>
	/// <param name="process"></param>
	/// <param name="address"></param>
	/// <param name="imageLayout"></param>
	/// <param name="missingRanges">Parts of the headers or sections which can't be read and are filled with zeros</param>
	/// <param name="newHeader">Replaces the header in memory, see <see cref="PEHeaderRebuilder"/></param>
	/// <returns></returns>
	public static byte[]? Dump(NativeProcess process, nuint address, ref ImageLayout imageLayout, out List<(uint Offset, uint Size)> missingRanges, byte[]? newHeader = null) {
		missingRanges = new List<(uint Offset, uint Size)>();
		var peHeader = newHeader ?? ReadHeader(process, address, ref imageLayout);
		if (peHeader is null)
			return null;
		using var peInfo = new PEImage(peHeader, false);
		uint imageSize = GetImageSize(peInfo, imageLayout);
		// 获取模块在内存中的大小

		var peImage = new byte[imageSize];
		var unreadRanges = ReadAvailable(process, address, peImage);
		if (newHeader is not null)
			Buffer.BlockCopy(newHeader, 0, peImage, 0, Math.Min(newHeader.Length, peImage.Length));
		// 转储

		foreach (var (offset, size) in GetContentRanges(peInfo, imageLayout, imageSize).Skip(newHeader is null ? 0 : 1)) {
			foreach (var unread in unreadRanges) {
				uint start = Math.Max(offset, unread.Offset);
				uint end = Math.Min(offset + size, unread.Offset + unread.Size);
				if (start < end)
					missingRanges.Add((start, end - start));
			}
		}
		// Gaps between sections may be unreadable in a complete image, only report lost content
		return peImage;
	}

	static byte[]? ReadHeader(NativeProcess process, nuint address, ref ImageLayout imageLayout) {
		var firstPageInfo = process.EnumeratePageInfos((void*)address, (void*)address).FirstOrDefault();
		if (firstPageInfo is null || !IsValidPage(firstPageInfo))
			return null;
		// 判断内存页是否有效

		bool atPageHeader = address == (nuint)firstPageInfo.Address;
		if (!atPageHeader)
			imageLayout = ImageLayout.File;
		// 如果不在内存页头部，只可能是文件布局

		ulong headerSize = (ulong)firstPageInfo.Address + (ulong)firstPageInfo.Size - address;
		var peHeader = new byte[(int)Math.Min(headerSize, MaxHeaderSize)];
		if (!process.TryReadBytes((void*)address, peHeader))
			return null;
		return peHeader;
	}

	/// <summary>
	/// Read everything that is readable and return the ranges that are not
	/// </summary>
	static List<(uint Offset, uint Size)> ReadAvailable(NativeProcess process, nuint address, byte[] buffer) {
		var unreadRanges = new List<(uint Offset, uint Size)>();
		ulong imageStart = address;
		ulong imageEnd = imageStart + (uint)buffer.Length;
		ulong position = imageStart;
		foreach (var pageInfo in process.EnumeratePageInfos((void*)address, (void*)(nuint)imageEnd)) {
			ulong start = Math.Max((ulong)pageInfo.Address, position);
			ulong end = Math.Min((ulong)pageInfo.Address + (ulong)pageInfo.Size, imageEnd);
			if (start >= end)
				continue;

			if (start > position)
				unreadRanges.Add(((uint)(position - imageStart), (uint)(start - position)));
			position = end;
			if (!IsValidPage(pageInfo)) {
				unreadRanges.Add(((uint)(start - imageStart), (uint)(end - start)));
				continue;
			}
			if (process.TryReadBytes((void*)(nuint)start, buffer, (uint)(start - imageStart), (uint)(end - start)))
				continue;

			// The protection can change while the target is running, save the pages which are still readable
			while (start < end) {
				ulong next = Math.Min((start / PageSize + 1) * PageSize, end);
				if (!process.TryReadBytes((void*)(nuint)start, buffer, (uint)(start - imageStart), (uint)(next - start)))
					unreadRanges.Add(((uint)(start - imageStart), (uint)(next - start)));
				start = next;
			}
		}
		if (position < imageEnd)
			unreadRanges.Add(((uint)(position - imageStart), (uint)(imageEnd - position)));
		return unreadRanges;
	}

	/// <summary>
	/// Get ranges of headers and sections which end up in the dumped file
	/// </summary>
	static IEnumerable<(uint Offset, uint Size)> GetContentRanges(PEImage peHeader, ImageLayout imageLayout, uint imageSize) {
		// The header is the first range
		yield return (0, Math.Min((uint)peHeader.ImageSectionHeaders.Last().EndOffset, imageSize));
		foreach (var sectionHeader in peHeader.ImageSectionHeaders) {
			uint offset = imageLayout == ImageLayout.File ? sectionHeader.PointerToRawData : (uint)sectionHeader.VirtualAddress;
			uint size = sectionHeader.SizeOfRawData;
			if (imageLayout == ImageLayout.Memory && sectionHeader.VirtualSize != 0)
				size = Math.Min(size, sectionHeader.VirtualSize);
			if (offset < imageSize)
				yield return (offset, Math.Min(size, imageSize - offset));
		}
	}

	public static string FormatRanges(nuint address, List<(uint Offset, uint Size)> ranges) {
		return string.Join(", ", ranges.Select(t => $"{Formatter.FormatHex(address + t.Offset)}-{Formatter.FormatHex(address + t.Offset + t.Size)}"));
	}

	public static bool IsValidPage(PageInfo pageInfo) {
		return pageInfo.Protection != 0 && (pageInfo.Protection & (MemoryProtection.NoAccess | MemoryProtection.Guard)) == 0 && (ulong)pageInfo.Size <= int.MaxValue;
	}

	/// <summary>
	/// 转换模块布局
	/// </summary>
	/// <param name="peImage"></param>
	/// <param name="fromImageLayout"></param>
	/// <param name="toImageLayout"></param>
	/// <returns></returns>
	public static byte[] ConvertImageLayout(byte[] peImage, ImageLayout fromImageLayout, ImageLayout toImageLayout) {
		switch (fromImageLayout) {
		case ImageLayout.File:
		case ImageLayout.Memory:
			break;
		default:
			throw new ArgumentOutOfRangeException(nameof(fromImageLayout));
		}
		switch (toImageLayout) {
		case ImageLayout.File:
		case ImageLayout.Memory:
			break;
		default:
			throw new ArgumentOutOfRangeException(nameof(toImageLayout));
		}
		if (peImage is null)
			throw new ArgumentNullException(nameof(peImage));

		if (fromImageLayout == toImageLayout)
			return peImage;

		using var peHeader = new PEImage(peImage, false);
		if (peHeader.ImageSectionHeaders.Count == 0)
			throw new InvalidDataException("The PE image has no sections");
		var sections = new List<(uint HeaderOffset, uint Source, uint Destination, uint Size, bool IsClamped)>();
		ulong newSize = toImageLayout == ImageLayout.Memory ? GetImageSize(peHeader, toImageLayout) : 0;
		foreach (var sectionHeader in peHeader.ImageSectionHeaders) {
			bool toFile = toImageLayout == ImageLayout.File;
			uint source = toFile ? (uint)sectionHeader.VirtualAddress : sectionHeader.PointerToRawData;
			uint destination = toFile ? sectionHeader.PointerToRawData : (uint)sectionHeader.VirtualAddress;
			uint available = source < (uint)peImage.Length ? (uint)peImage.Length - source : 0;
			uint size = Math.Min(sectionHeader.SizeOfRawData, available);
			sections.Add(((uint)sectionHeader.StartOffset, source, destination, size, size != sectionHeader.SizeOfRawData));
			if (toFile)
				newSize = Math.Max(newSize, (ulong)destination + size);
		}
		// SizeOfRawData can be damaged, never copy more than what was read
		uint headerSize = (uint)peHeader.ImageSectionHeaders.Last().EndOffset;
		if (toImageLayout == ImageLayout.File)
			newSize = AlignUp(Math.Max(newSize, headerSize), peHeader.ImageNTHeaders.OptionalHeader.FileAlignment);
		CheckImageSize(newSize);

		var newPEImageData = new byte[newSize];
		Buffer.BlockCopy(peImage, 0, newPEImageData, 0, (int)Math.Min(headerSize, newSize));
		// 复制PE头
		foreach (var (headerOffset, source, destination, size, isClamped) in sections) {
			uint count = destination < newSize ? (uint)Math.Min(size, newSize - destination) : 0;
			if (count != 0)
				Buffer.BlockCopy(peImage, (int)source, newPEImageData, (int)destination, (int)count);
			if (isClamped && toImageLayout == ImageLayout.File)
				BitConverter.GetBytes(size).CopyTo(newPEImageData, (int)headerOffset + 0x10);
			// The section header must not point outside of the new file
		}
		return newPEImageData;
	}

	/// <summary>
	/// 获取模块大小
	/// </summary>
	/// <param name="peHeader"></param>
	/// <param name="imageLayout"></param>
	/// <returns></returns>
	public static uint GetImageSize(byte[] peHeader, ImageLayout imageLayout) {
		if (peHeader is null)
			throw new ArgumentNullException(nameof(peHeader));

		using var peImage = new PEImage(peHeader, false);
		return GetImageSize(peImage, imageLayout);
		// PEImage构造器中的imageLayout参数无关紧要，因为只需要解析PEHeader
	}

	/// <summary>
	/// 获取模块大小
	/// </summary>
	/// <param name="peHeader"></param>
	/// <param name="imageLayout"></param>
	/// <returns></returns>
	public static uint GetImageSize(PEImage peHeader, ImageLayout imageLayout) {
		if (peHeader.ImageSectionHeaders.Count == 0)
			throw new InvalidDataException("The PE image has no sections");

		uint alignment;
		ulong imageSize = 0;
		switch (imageLayout) {
		case ImageLayout.File:
			alignment = peHeader.ImageNTHeaders.OptionalHeader.FileAlignment;
			foreach (var sectionHeader in peHeader.ImageSectionHeaders)
				imageSize = Math.Max(imageSize, (ulong)sectionHeader.PointerToRawData + sectionHeader.SizeOfRawData);
			break;
		case ImageLayout.Memory:
			alignment = peHeader.ImageNTHeaders.OptionalHeader.SectionAlignment;
			foreach (var sectionHeader in peHeader.ImageSectionHeaders)
				imageSize = Math.Max(imageSize, (ulong)(uint)sectionHeader.VirtualAddress + sectionHeader.VirtualSize);
			break;
		default:
			throw new NotSupportedException();
		}
		// Sections are not always sorted, the last one doesn't have to be at the end
		imageSize = AlignUp(imageSize, alignment);
		CheckImageSize(imageSize);
		return (uint)imageSize;
	}

	static ulong AlignUp(ulong value, uint alignment) {
		return alignment == 0 || value % alignment == 0 ? value : value - (value % alignment) + alignment;
	}

	static void CheckImageSize(ulong imageSize) {
		if (imageSize == 0 || imageSize > MaxImageSize)
			throw new InvalidDataException($"The PE headers are damaged, image size is {Formatter.FormatHex(imageSize)}");
	}
}
