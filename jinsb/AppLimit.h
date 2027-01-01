//  AppLimit.h - remove installd's free-profile marks (the 3-app sideload limit).
//
//  Ported for Leslie's fork. The approach follows Cyanide-terminus
//  (kolbicz/Cyanide-terminus, AGPL-3.0; Cyanide/tweaks/lara_tools.m and
//  pm_local_root_remove_app_xattr in Cyanide/SettingsViewController.m, in
//  turn ported there from lara by rooootdev): list the sideloaded apps that
//  carry com.apple.installd.validatedByFreeProfile and removexattr it,
//  widening access only as needed (per-path sandbox extension, then a
//  temporary APFS inode owner change) and restoring/verifying afterwards.
//  Here it runs on jinsb's own kernel session (Kernel.m) and its sandbox
//  token / APFS ownership helpers (terminus/krw/sandbox_token), so no
//  Cyanide code is copied verbatim.
#import <UIKit/UIKit.h>

// Confirm, then run one kernel session that removes the marks and reports
// every app's result in the log and in a summary alert.
void applimit_present(UIViewController *host);
