/** @file
  Rewrite the BootOrder NvVar based on EVE-OS "opt/eve.bootorder" fw_cfg file.

  Copyright (C) 2012 - 2014, Red Hat, Inc.
  Copyright (c) 2013 - 2016, Intel Corporation. All rights reserved.<BR>
  Copyright (C) 2025 Zededa, Inc.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Library/QemuFwCfgLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootManagerLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Library/BaseLib.h>
#include <Library/PrintLib.h>
#include <Library/DevicePathLib.h>
#include <Library/EveBootOrderLib.h>
#include <Library/BaseMemoryLib.h>
#include <Guid/GlobalVariable.h>
#include <Guid/VirtioMmioTransport.h>

/**
  Layout of the fw_cfg opt/eve.bootorder file
**/
typedef struct {
  CHAR8 Magic[3]; // Signature: must be EVE
  UINT8 Size;     // Number of elements in the boot order array
  UINT8 *Boot;    // Array of indexes with the boot order
} EVE_BOOTORDER;

/**
  A simple array of Boot Option ID's.
**/
typedef struct {
  UINT16 *Data;
  UINTN  Allocated;
  UINTN  Produced;
} BOOT_ORDER;

/**

  Attempt to retrieve the "opt/eve.bootorder" fw_cfg file from QEMU. In
  case the file is found, set the boot order based on configuration
  retrieved from QEMU for EVE-OS.


  @retval RETURN_SUCCESS            The "opt/eve.bootorder" fw_cfg file has been
                                    parsed, and the referenced device-subtrees
                                    have been connected.

  @retval RETURN_UNSUPPORTED        QEMU's fw_cfg is not supported.

  @retval RETURN_NOT_FOUND          Empty or nonexistent "opt/eve.bootorder" fw_cfg
                                    file.

  @retval RETURN_INVALID_PARAMETER  Parse error in the "opt/eve.bootorder" fw_cfg file.

  @retval RETURN_OUT_OF_RESOURCES   Memory allocation failed.

  @return                           Error statuses propagated from underlying
                                    functions.
**/
RETURN_STATUS
EFIAPI
SetBootOrderFromEve (
  VOID
  )
{
  RETURN_STATUS                    Status;
  FIRMWARE_CONFIG_ITEM             FwCfgItem;
  UINTN                            FwCfgSize;
  UINT8                            *FwCfg;
  BOOT_ORDER                       BootOrder;
  EFI_BOOT_MANAGER_LOAD_OPTION     *BootOptions;
  UINTN                            BootOptionCount;
  EVE_BOOTORDER                    EveBootOrder;

  Status = QemuFwCfgFindFile ("opt/eve.bootorder", &FwCfgItem, &FwCfgSize);
  if (RETURN_ERROR (Status)) {
    return Status;
  }

  if (FwCfgSize == 0) {
    return RETURN_NOT_FOUND;
  }

  FwCfg = AllocatePool (FwCfgSize);
  if (FwCfg == NULL) {
    return RETURN_OUT_OF_RESOURCES;
  }

  QemuFwCfgSelectItem (FwCfgItem);
  QemuFwCfgReadBytes (FwCfgSize, FwCfg);

  // Check the fw_cfg file: the layout should have at least:
  // EVE signature
  // Size of array (minimum 1 element)
  // Array of indexes that follow the boot order (at least 1 element)
  if (FwCfgSize < sizeof(EveBootOrder.Magic) + sizeof(EveBootOrder.Size) +
      sizeof(UINT8)) {
    Status = RETURN_INVALID_PARAMETER;
    goto ErrorFreeFwCfg;
  }

  CopyMem(&EveBootOrder, FwCfg, sizeof(EveBootOrder.Magic) + sizeof(EveBootOrder.Size));
  if (EveBootOrder.Magic[0] != 'E' || EveBootOrder.Magic[1] != 'V' ||
      EveBootOrder.Magic[2] != 'E') {
    Status = RETURN_INVALID_PARAMETER;
    goto ErrorFreeFwCfg;
  }

  // Copy the rest of the data
  EveBootOrder.Boot = AllocatePool (EveBootOrder.Size * sizeof(UINT8));
  if (EveBootOrder.Boot == NULL) {
    Status = RETURN_OUT_OF_RESOURCES;
    goto ErrorFreeFwCfg;
  }
  CopyMem(EveBootOrder.Boot, &FwCfg[(sizeof(CHAR8) * 2) + sizeof(EveBootOrder.Size)],
      EveBootOrder.Size * sizeof(UINT8));

  DEBUG ((DEBUG_VERBOSE, "%a: FwCfg EVE-OS file found!\n", __FUNCTION__));

  // Load boot options
  BootOptions = EfiBootManagerGetLoadOptions (
      &BootOptionCount, LoadOptionTypeBoot
      );
  if (BootOptions == NULL) {
    Status = RETURN_NOT_FOUND;
    goto ErrorFreeEveBootOrder;
  }

  // Create an array for boot order
  BootOrder.Produced  = BootOptionCount;
  BootOrder.Allocated = BootOptionCount;
  BootOrder.Data = AllocatePool (
      BootOrder.Allocated * sizeof (*BootOrder.Data)
      );
  if (BootOrder.Data == NULL) {
    Status = RETURN_OUT_OF_RESOURCES;
    goto ErrorFreeBootOptions;
  }
  // Store the current boot sequence (indexes)
  for (UINTN Index = 0; Index < BootOptionCount; Index++) {
    BootOrder.Data[Index] = BootOptions[Index].OptionNumber;
  }

  // Now we just need to re-order the vector according to the indexes
  // from EVE bootloader file
  for (UINTN Index = 0; Index < EveBootOrder.Size; Index++) {
    UINTN pos = EveBootOrder.Boot[Index];
    // check the index
    if (pos > BootOptionCount) {
      pos = BootOptionCount - 1;
    }
    // Move to the correct position
    BootOrder.Data[Index] = BootOptions[pos].OptionNumber;
  }

  //
  // See Table 10 in the UEFI Spec 2.3.1 with Errata C for the required
  // attributes.
  //
  Status = gRT->SetVariable (
      L"BootOrder",
      &gEfiGlobalVariableGuid,
      EFI_VARIABLE_NON_VOLATILE |
      EFI_VARIABLE_BOOTSERVICE_ACCESS |
      EFI_VARIABLE_RUNTIME_ACCESS,
      BootOrder.Produced * sizeof (*BootOrder.Data),
      BootOrder.Data
      );
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "%a: setting BootOrder: %r\n", __FUNCTION__,
          Status));
    goto ErrorFreeBootOrder;
  }

 DEBUG ((DEBUG_INFO, "%a: setting BootOrder: success\n", __FUNCTION__));

ErrorFreeBootOrder:
  FreePool (BootOrder.Data);

ErrorFreeBootOptions:
  EfiBootManagerFreeLoadOptions (BootOptions, BootOptionCount);

ErrorFreeEveBootOrder:
  FreePool (EveBootOrder.Boot);

ErrorFreeFwCfg:
  FreePool (FwCfg);

  return Status;
}
