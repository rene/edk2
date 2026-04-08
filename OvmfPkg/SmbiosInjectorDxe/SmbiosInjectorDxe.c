/**
 * SmbiosInjectorDxe.c
 *
 * EDK2 DXE driver that injects custom SMBIOS records (Type 0, Type 1)
 * using the EFI_SMBIOS_PROTOCOL.  SmbiosDxe (which runs earlier in DXE)
 * owns InstallConfigurationTable(); this driver just feeds it records.
 *
 * The resulting table is visible to every subsequent stage:
 *   EDK2 BDS → GRUB → Linux kernel (dmi_scan.c)
 *
 * To inject a SoC serial obtained at runtime (e.g. from ChipInfo protocol
 * or a fused register), replace the MY_SERIAL_NUMBER define with a
 * runtime read before calling AddSmbiosRecords().
 */

#include <Uefi.h>
#include <Library/UefiDriverEntryPoint.h>
#include <Library/UefiBootServicesTableLib.h>   /* gBS, gST             */
#include <Library/UefiLib.h>                    /* Print(), etc.        */
#include <Library/DebugLib.h>                   /* DEBUG(), ASSERT()    */
#include <Library/BaseMemoryLib.h>              /* ZeroMem(), CopyMem() */
#include <Library/MemoryAllocationLib.h>        /* AllocateZeroPool()   */
#include <Library/BaseLib.h>                    /* AsciiStrLen()        */
#include <Protocol/Smbios.h>                    /* EFI_SMBIOS_PROTOCOL  */

/* ------------------------------------------------------------------ */
/*  Customise these for your platform                                   */
/* ------------------------------------------------------------------ */

#define MY_BIOS_VENDOR      "MyFirmware Inc."
#define MY_BIOS_VERSION     "2.0.0"
#define MY_BIOS_DATE        "04/08/2026"

#define MY_SYS_MANUFACTURER "EVE-OS"
#define MY_SYS_PRODUCT      "CustomBoard for EVE-OS"
#define MY_SYS_VERSION      "2.0"
#define MY_SYS_SERIAL       "SN-EDK2-DEADBEEF"    /* <-- change/compute */
#define MY_SYS_SKU          "SKU-0042"
#define MY_SYS_FAMILY       "EmbeddedFamily"

/* UUID: all-zeros = "not settable" per SMBIOS spec */
STATIC CONST UINT8 MySystemUuid[16] = { 0 };

/* ------------------------------------------------------------------ */
/*  SMBIOS Type 0 — BIOS Information                                   */
/*                                                                      */
/*  EDK2 uses a "header + strings" layout.  The strings section is     */
/*  appended immediately after the formatted struct, as a sequence of  */
/*  NUL-terminated ASCII strings, terminated by a double NUL.          */
/* ------------------------------------------------------------------ */

#pragma pack(1)

typedef struct {
    SMBIOS_STRUCTURE    Hdr;                    /* Type=0, Length, Handle */
    SMBIOS_TABLE_STRING Vendor;                 /* index 1                */
    SMBIOS_TABLE_STRING BiosVersion;            /* index 2                */
    UINT16              BiosSegment;
    SMBIOS_TABLE_STRING BiosReleaseDate;        /* index 3                */
    UINT8               BiosSize;
    UINT64              BiosCharacteristics;
    UINT8               BIOSCharacteristicsExtensionBytes[2];
    UINT8               SystemBiosMajorRelease;
    UINT8               SystemBiosMinorRelease;
    UINT8               EmbeddedControllerFirmwareMajorRelease;
    UINT8               EmbeddedControllerFirmwareMinorRelease;
    /* --- string section follows in the allocated buffer --- */
    CHAR8               Strings[
        sizeof(MY_BIOS_VENDOR) +
        sizeof(MY_BIOS_VERSION) +
        sizeof(MY_BIOS_DATE) +
        1                                       /* double-NUL terminator  */
    ];
} MY_SMBIOS_TYPE0;

/* ------------------------------------------------------------------ */
/*  SMBIOS Type 1 — System Information                                  */
/* ------------------------------------------------------------------ */

typedef struct {
    SMBIOS_STRUCTURE    Hdr;
    SMBIOS_TABLE_STRING Manufacturer;           /* index 1                */
    SMBIOS_TABLE_STRING ProductName;            /* index 2                */
    SMBIOS_TABLE_STRING Version;               /* index 3                */
    SMBIOS_TABLE_STRING SerialNumber;           /* index 4  <-- KEY       */
    UINT8               Uuid[16];
    UINT8               WakeUpType;
    SMBIOS_TABLE_STRING SKUNumber;              /* index 5                */
    SMBIOS_TABLE_STRING Family;                 /* index 6                */
    /* --- string section --- */
    CHAR8               Strings[
        sizeof(MY_SYS_MANUFACTURER) +
        sizeof(MY_SYS_PRODUCT) +
        sizeof(MY_SYS_VERSION) +
        sizeof(MY_SYS_SERIAL) +
        sizeof(MY_SYS_SKU) +
        sizeof(MY_SYS_FAMILY) +
        1
    ];
} MY_SMBIOS_TYPE1;

#pragma pack()

/* ------------------------------------------------------------------ */
/*  Helpers                                                             */
/* ------------------------------------------------------------------ */

/**
 * Copy a C string into dest and advance dest past the NUL terminator.
 */
STATIC CHAR8 *AppendSmbiosString(CHAR8 *Dest, CONST CHAR8 *Src)
{
    UINTN Len = AsciiStrLen(Src);
    CopyMem(Dest, Src, Len + 1);   /* include NUL */
    return Dest + Len + 1;
}

/* ------------------------------------------------------------------ */
/*  Record builders                                                     */
/* ------------------------------------------------------------------ */

STATIC EFI_STATUS AddType0Record(EFI_SMBIOS_PROTOCOL *Smbios)
{
    MY_SMBIOS_TYPE0 *Record;
    EFI_SMBIOS_HANDLE Handle = SMBIOS_HANDLE_PI_RESERVED; /* auto-assign */
    CHAR8 *Sp;

    Record = AllocateZeroPool(sizeof(MY_SMBIOS_TYPE0));
    if (Record == NULL) return EFI_OUT_OF_RESOURCES;

    /* Formatted area */
    Record->Hdr.Type                                    = SMBIOS_TYPE_BIOS_INFORMATION;
    Record->Hdr.Length                                  = sizeof(MY_SMBIOS_TYPE0)
                                                          - sizeof(Record->Strings);
    Record->Hdr.Handle                                  = 0;   /* overwritten by protocol */
    Record->Vendor                                      = 1;
    Record->BiosVersion                                 = 2;
    Record->BiosSegment                                 = 0xF000;
    Record->BiosReleaseDate                             = 3;
    Record->BiosSize                                    = 0xFF;
    Record->BiosCharacteristics                         = 0;
    Record->SystemBiosMajorRelease                      = 2;
    Record->SystemBiosMinorRelease                      = 0;
    Record->EmbeddedControllerFirmwareMajorRelease      = 0xFF;
    Record->EmbeddedControllerFirmwareMinorRelease      = 0xFF;

    /* String section */
    Sp = Record->Strings;
    Sp = AppendSmbiosString(Sp, MY_BIOS_VENDOR);
    Sp = AppendSmbiosString(Sp, MY_BIOS_VERSION);
    Sp = AppendSmbiosString(Sp, MY_BIOS_DATE);
    *Sp = 0x00;   /* double-NUL end-of-strings */

    EFI_STATUS Status = Smbios->Add(
        Smbios,
        NULL,
        &Handle,
        (EFI_SMBIOS_TABLE_HEADER *)Record
    );

    FreePool(Record);

    if (EFI_ERROR(Status))
        DEBUG((DEBUG_ERROR, "SmbiosInjector: Add Type0 failed: %r\n", Status));
    else
        DEBUG((DEBUG_INFO,  "SmbiosInjector: Type0 added, handle=0x%04x\n", Handle));

    return Status;
}

STATIC EFI_STATUS AddType1Record(
    EFI_SMBIOS_PROTOCOL *Smbios,
    CONST CHAR8         *SerialNumber   /* pass NULL to use compile-time default */
)
{
    MY_SMBIOS_TYPE1  *Record;
    EFI_SMBIOS_HANDLE Handle = SMBIOS_HANDLE_PI_RESERVED;
    CHAR8 *Sp;
    CONST CHAR8 *Serial = (SerialNumber != NULL) ? SerialNumber : MY_SYS_SERIAL;

    Record = AllocateZeroPool(sizeof(MY_SMBIOS_TYPE1));
    if (Record == NULL) return EFI_OUT_OF_RESOURCES;

    /* Formatted area */
    Record->Hdr.Type         = SMBIOS_TYPE_SYSTEM_INFORMATION;
    Record->Hdr.Length       = sizeof(MY_SMBIOS_TYPE1) - sizeof(Record->Strings);
    Record->Hdr.Handle       = 0;
    Record->Manufacturer     = 1;
    Record->ProductName      = 2;
    Record->Version          = 3;
    Record->SerialNumber     = 4;    /* 4th string in the section      */
    Record->WakeUpType       = SystemWakeupTypePowerSwitch;
    Record->SKUNumber        = 5;
    Record->Family           = 6;
    CopyMem(Record->Uuid, MySystemUuid, 16);

    /* String section */
    Sp = Record->Strings;
    Sp = AppendSmbiosString(Sp, MY_SYS_MANUFACTURER);
    Sp = AppendSmbiosString(Sp, MY_SYS_PRODUCT);
    Sp = AppendSmbiosString(Sp, MY_SYS_VERSION);
    Sp = AppendSmbiosString(Sp, Serial);            /* serial goes here   */
    Sp = AppendSmbiosString(Sp, MY_SYS_SKU);
    Sp = AppendSmbiosString(Sp, MY_SYS_FAMILY);
    *Sp = 0x00;

    EFI_STATUS Status = Smbios->Add(
        Smbios,
        NULL,
        &Handle,
        (EFI_SMBIOS_TABLE_HEADER *)Record
    );

    FreePool(Record);

    if (EFI_ERROR(Status))
        DEBUG((DEBUG_ERROR, "SmbiosInjector: Add Type1 failed: %r\n", Status));
    else
        DEBUG((DEBUG_INFO,  "SmbiosInjector: Type1 added, handle=0x%04x, serial=%a\n",
               Handle, Serial));

    return Status;
}

/* ------------------------------------------------------------------ */
/*  Optional: read serial from Qualcomm EFI ChipInfo protocol          */
/*  (only present on Snapdragon platforms)                              */
/* ------------------------------------------------------------------ */

STATIC EFI_GUID mChipInfoGuid = {
    0x61224DA7, 0x4825, 0x4B8E,
    { 0x93, 0x01, 0xCF, 0x83, 0x46, 0x1E, 0x44, 0x45 }
};

/* Minimal vtable layout — consult Qualcomm EDK2 headers for full def */
typedef struct _EFI_CHIPINFO_PROTOCOL EFI_CHIPINFO_PROTOCOL;
typedef EFI_STATUS (EFIAPI *EFI_CHIPINFO_GET_SERIAL)(
    EFI_CHIPINFO_PROTOCOL *This,
    UINT64                *SerialNumber
);
struct _EFI_CHIPINFO_PROTOCOL {
    UINT32                      Revision;
    VOID                       *GetChipIdString;  /* skip */
    VOID                       *GetChipId;        /* skip */
    EFI_CHIPINFO_GET_SERIAL     GetSerialNumber;
    /* ... other methods omitted */
};

/**
 * Try to read the SoC serial via Qualcomm ChipInfo.
 * Writes a hex string into OutBuf (must be >= 20 bytes).
 * Returns FALSE if the protocol is not available.
 */
STATIC BOOLEAN TryGetSoCSerial(CHAR8 *OutBuf, UINTN BufSize)
{
    EFI_CHIPINFO_PROTOCOL *ChipInfo = NULL;
    UINT64 Serial = 0;

    EFI_STATUS Status = gBS->LocateProtocol(
        &mChipInfoGuid, NULL, (VOID **)&ChipInfo
    );
    if (EFI_ERROR(Status) || ChipInfo == NULL) {
        DEBUG((DEBUG_INFO, "SmbiosInjector: ChipInfo protocol not found\n"));
        return FALSE;
    }

    Status = ChipInfo->GetSerialNumber(ChipInfo, &Serial);
    if (EFI_ERROR(Status)) {
        DEBUG((DEBUG_WARN, "SmbiosInjector: GetSerialNumber failed: %r\n", Status));
        return FALSE;
    }

    /* Format as zero-padded hex string */
    AsciiPrint(OutBuf, BufSize, "SN-%016llX", Serial);
    DEBUG((DEBUG_INFO, "SmbiosInjector: SoC serial = %a\n", OutBuf));
    return TRUE;
}

/* ------------------------------------------------------------------ */
/*  DXE Driver Entry Point                                              */
/* ------------------------------------------------------------------ */

EFI_STATUS EFIAPI SmbiosInjectorDxeEntry(
    IN EFI_HANDLE        ImageHandle,
    IN EFI_SYSTEM_TABLE *SystemTable
)
{
    EFI_STATUS           Status;
    EFI_SMBIOS_PROTOCOL *Smbios = NULL;
    CHAR8                SerialBuf[32];
    CONST CHAR8         *Serial = NULL;

    DEBUG((DEBUG_INFO, "SmbiosInjector: DXE driver starting\n"));

    /* ---- Locate the SMBIOS protocol (provided by SmbiosDxe) ------- */
    Status = gBS->LocateProtocol(
        &gEfiSmbiosProtocolGuid,
        NULL,
        (VOID **)&Smbios
    );
    if (EFI_ERROR(Status)) {
        DEBUG((DEBUG_ERROR,
               "SmbiosInjector: EFI_SMBIOS_PROTOCOL not found: %r\n"
               "  Ensure MdeModulePkg/Universal/SmbiosDxe is in your DSC.\n",
               Status));
        return Status;
    }

    /* ---- Optionally read serial from SoC hardware ----------------- */
    if (TryGetSoCSerial(SerialBuf, sizeof(SerialBuf)))
        Serial = SerialBuf;   /* use hardware serial */
    /* else Serial stays NULL → AddType1Record uses MY_SYS_SERIAL      */

    /* ---- Add SMBIOS records --------------------------------------- */
    Status = AddType0Record(Smbios);
    if (EFI_ERROR(Status)) return Status;

    Status = AddType1Record(Smbios, Serial);
    if (EFI_ERROR(Status)) return Status;

    DEBUG((DEBUG_INFO, "SmbiosInjector: all records added successfully\n"));
    return EFI_SUCCESS;
}
