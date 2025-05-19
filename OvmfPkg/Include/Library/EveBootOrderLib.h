/** @file
  Rewrite the BootOrder NvVar based on EVE-OS "opt/eve.bootorder" fw_cfg file --
  include file.

  Copyright (C) 2012-2014, Red Hat, Inc.
  Copyright (C) 2025 Zededa, Inc.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef __EVE_BOOT_ORDER_LIB_H__
#define __EVE_BOOT_ORDER_LIB_H__

#include <Uefi/UefiBaseType.h>
#include <Base.h>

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
  );

#endif
