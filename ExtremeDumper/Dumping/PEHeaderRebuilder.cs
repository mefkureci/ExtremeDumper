using System;
using System.Collections.Generic;
using dnlib.PE;
using NativeSharp;

namespace ExtremeDumper.Dumping;

/// <summary>
/// Finds .NET images without a usable PE header and creates a new header for them.
/// </summary>
/// <remarks>
/// The COR20 header stores the RVA of the metadata. Together with the address where the metadata was found it gives
/// the start of the image, the PE header is not needed for that.
/// </remarks>
static unsafe class PEHeaderRebuilder {
	public const uint MetadataSignature = 0x424A5342;

	const int HeaderSize = 0x1000;
	const int FileHeaderSize = 0x200;
	const int CorHeaderSize = 0x48;
	const uint MaxImageSize = 0x4000000;

	/// <summary>
	/// Find images whose metadata is at <paramref name="metadataOffset"/>
	/// </summary>
	public static List<(nuint Address, ImageLayout Layout, uint CorOffset, uint CorRVA)> FindImages(nuint regionAddress, byte[] region, int metadataOffset) {
		var images = new List<(nuint Address, ImageLayout Layout, uint CorOffset, uint CorRVA)>();
		ulong metadataAddress = (ulong)regionAddress + (uint)metadataOffset;
		for (int i = 0; i <= region.Length - CorHeaderSize; i += 4) {
			if (BitConverter.ToUInt32(region, i) != CorHeaderSize || BitConverter.ToUInt16(region, i + 4) != 2)
				continue;
			uint metadataRVA = BitConverter.ToUInt32(region, i + 8);
			uint metadataSize = BitConverter.ToUInt32(region, i + 12);
			if (metadataRVA == 0 || metadataRVA > metadataAddress || metadataSize < 0x20 || metadataSize > MaxImageSize)
				continue;

			ulong imageBase = metadataAddress - metadataRVA;
			ulong corAddress = (ulong)regionAddress + (uint)i;
			if (imageBase % HeaderSize == 0 && corAddress >= imageBase + HeaderSize && corAddress - imageBase < MaxImageSize)
				images.Add(((nuint)imageBase, ImageLayout.Memory, (uint)(corAddress - imageBase), (uint)(corAddress - imageBase)));

			// File layout: the image start can't be calculated, only accept the start of the memory region
			long delta = metadataRVA - (long)metadataOffset;
			if (delta > 0 && (delta + FileHeaderSize) % HeaderSize == 0 && i >= FileHeaderSize)
				images.Add((regionAddress, ImageLayout.File, (uint)i, (uint)(i + delta)));
		}
		return images;
	}

	/// <summary>
	/// Get a header for an image whose own header is damaged
	/// </summary>
	/// <param name="repaired">What was repaired: signatures, directory or header (completely new)</param>
	/// <returns><see langword="null"/> if the header is not damaged or can't be replaced</returns>
	public static byte[]? GetHeader(NativeProcess process, nuint address, ImageLayout imageLayout, uint corOffset, uint corRVA, out string? repaired) {
		repaired = null;
		var header = new byte[HeaderSize];
		if (process.TryReadBytes((void*)address, header)) {
			uint ntOffset = BitConverter.ToUInt32(header, 0x3C);
			bool isDosValid = BitConverter.ToUInt16(header, 0) == 0x5A4D;
			bool isInHeader = ntOffset >= 0x40 && ntOffset <= HeaderSize - 0x200;
			if (isDosValid && ntOffset > HeaderSize - 0x200)
				return null;
			// Unusual but maybe valid, don't touch it

			bool isValid = isDosValid && isInHeader && BitConverter.ToUInt32(header, (int)ntOffset) == 0x00004550;
			if (isInHeader) {
				Write16(header, 0, 0x5A4D);
				Write32(header, (int)ntOffset, 0x00004550);
				if (FixCorDirectory(header, (int)ntOffset, corRVA, out bool isDirectoryChanged) && HasSectionAt(header, imageLayout, corOffset, corRVA)) {
					if (isValid && !isDirectoryChanged)
						return null;
					repaired = isValid ? "directory" : "signatures";
					return header;
				}
			}
			if (isValid)
				return null;
		}

		var newHeader = CreateHeader(process, address, imageLayout, corOffset, corRVA);
		if (newHeader is not null)
			repaired = "header";
		return newHeader;
	}

	static bool FixCorDirectory(byte[] header, int ntOffset, uint corRVA, out bool isChanged) {
		isChanged = false;
		int optionalHeader = ntOffset + 0x18;
		int directories;
		switch (BitConverter.ToUInt16(header, optionalHeader)) {
		case 0x010B:
			directories = optionalHeader + 0x60;
			break;
		case 0x020B:
			directories = optionalHeader + 0x70;
			break;
		default:
			return false;
		}
		if (BitConverter.ToUInt32(header, directories - 4) < 15)
			return false;

		int corDirectory = directories + 14 * 8;
		if (BitConverter.ToUInt32(header, corDirectory) != corRVA) {
			Write32(header, corDirectory, corRVA);
			Write32(header, corDirectory + 4, CorHeaderSize);
			isChanged = true;
		}
		return true;
	}

	static bool HasSectionAt(byte[] header, ImageLayout imageLayout, uint corOffset, uint corRVA) {
		try {
			using var peHeader = new PEImage(header, false);
			foreach (var section in peHeader.ImageSectionHeaders) {
				uint start = (uint)section.VirtualAddress;
				if (corRVA < start || corRVA - start >= Math.Max(section.VirtualSize, section.SizeOfRawData))
					continue;
				return corOffset == (imageLayout == ImageLayout.File ? corRVA - start + section.PointerToRawData : corRVA);
			}
		}
		catch {
			// The remaining header is damaged too
		}
		return false;
	}

	/// <summary>
	/// Create a header with one section, which contains everything after the header
	/// </summary>
	static byte[]? CreateHeader(NativeProcess process, nuint address, ImageLayout imageLayout, uint corOffset, uint corRVA) {
		var corHeader = new byte[CorHeaderSize];
		if (!process.TryReadBytes((void*)(address + corOffset), corHeader))
			return null;
		bool isDll = BitConverter.ToUInt32(corHeader, 0x14) == 0;

		bool isFile = imageLayout == ImageLayout.File;
		int headerSize = isFile ? FileHeaderSize : HeaderSize;
		var (rawStart, rawEnd) = GetContent(process, address, imageLayout, corOffset, (uint)headerSize);
		if (rawEnd <= corOffset)
			return null;
		uint sectionRVA = rawStart + (corRVA - corOffset);
		uint sectionSize = rawEnd - rawStart;
		if (sectionRVA % HeaderSize != 0)
			return null;

		var header = new byte[headerSize];
		Write16(header, 0, 0x5A4D);
		Write32(header, 0x3C, 0x80);
		Write32(header, 0x80, 0x00004550);
		Write16(header, 0x84, 0x014C);
		Write16(header, 0x86, 1);
		Write16(header, 0x94, 0xE0);
		Write16(header, 0x96, (ushort)(isDll ? 0x2102 : 0x0102));
		// File header, the original machine type is lost

		const int OptionalHeader = 0x98;
		Write16(header, OptionalHeader, 0x010B);
		Write32(header, OptionalHeader + 0x04, sectionSize);
		Write32(header, OptionalHeader + 0x14, sectionRVA);
		Write32(header, OptionalHeader + 0x1C, 0x00400000);
		Write32(header, OptionalHeader + 0x20, HeaderSize);
		Write32(header, OptionalHeader + 0x24, (uint)headerSize);
		Write16(header, OptionalHeader + 0x28, 4);
		Write16(header, OptionalHeader + 0x30, 4);
		Write32(header, OptionalHeader + 0x38, (sectionRVA + sectionSize + HeaderSize - 1) & ~(uint)(HeaderSize - 1));
		Write32(header, OptionalHeader + 0x3C, (uint)headerSize);
		Write16(header, OptionalHeader + 0x44, 3);
		Write16(header, OptionalHeader + 0x46, 0x8540);
		Write32(header, OptionalHeader + 0x48, 0x100000);
		Write32(header, OptionalHeader + 0x4C, 0x1000);
		Write32(header, OptionalHeader + 0x50, 0x100000);
		Write32(header, OptionalHeader + 0x54, 0x1000);
		Write32(header, OptionalHeader + 0x5C, 16);
		Write32(header, OptionalHeader + 0x60 + 14 * 8, corRVA);
		Write32(header, OptionalHeader + 0x60 + 14 * 8 + 4, CorHeaderSize);

		const int Section = OptionalHeader + 0xE0;
		System.Text.Encoding.ASCII.GetBytes(".text").CopyTo(header, Section);
		Write32(header, Section + 0x08, sectionSize);
		Write32(header, Section + 0x0C, sectionRVA);
		Write32(header, Section + 0x10, sectionSize);
		Write32(header, Section + 0x14, rawStart);
		Write32(header, Section + 0x24, 0x60000020);
		return header;
	}

	/// <summary>
	/// Get the readable range around the COR20 header, without the PE header
	/// </summary>
	static (uint Start, uint End) GetContent(NativeProcess process, nuint address, ImageLayout imageLayout, uint corOffset, uint headerSize) {
		ulong start = (ulong)address + headerSize;
		ulong corAddress = (ulong)address + corOffset;
		ulong limit = (ulong)address + MaxImageSize;
		ulong end = start;
		var signature = new byte[2];
		foreach (var pageInfo in process.EnumeratePageInfos((void*)(nuint)start, (void*)(nuint)limit)) {
			ulong pageStart = (ulong)pageInfo.Address;
			ulong pageEnd = Math.Min(pageStart + (ulong)pageInfo.Size, limit);
			if (!PEImageDumper.IsValidPage(pageInfo)) {
				if (pageStart > corAddress)
					break;
				start = end = pageEnd;
				continue;
			}
			if (pageStart > corAddress && process.TryReadBytes(pageInfo.Address, signature) && signature[0] == 'M' && signature[1] == 'Z')
				break;
			// The next image
			end = pageEnd;
			if (imageLayout == ImageLayout.File)
				break;
		}
		return ((uint)(start - address), (uint)(end - address));
	}

	static void Write16(byte[] data, int offset, ushort value) {
		BitConverter.GetBytes(value).CopyTo(data, offset);
	}

	static void Write32(byte[] data, int offset, uint value) {
		BitConverter.GetBytes(value).CopyTo(data, offset);
	}
}
