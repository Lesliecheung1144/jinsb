//  AppLimit.m - see AppLimit.h for provenance (Cyanide-terminus / lara, AGPL-3.0).
#import "AppLimit.h"
#import "Kernel.h"
#import "Prefs.h"
#import "ViewController.h"
#import "sandbox_token.h"
#include <errno.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

extern int64_t sandbox_extension_consume(const char *token);

static const char *const kFreeProfileXattr = "com.apple.installd.validatedByFreeProfile";
static NSString *const kBundleRoot = @"/var/containers/Bundle/Application";

static NSMutableArray<NSString *> *gLines;
static void line(NSString *s) {
    app_log([@"[LIMIT] " stringByAppendingString:s].UTF8String);
    @synchronized (gLines) { [gLines addObject:s]; }
}
static krw_log_block_t logger(void) {
    return ^(NSString *s) { app_log(s.UTF8String); };
}

// A read-write sandbox extension for exactly this path, consumed here.
// The broad /private/var token from the kernel session does not cover
// another app's bundle, so each bundle needs its own (as in Cyanide).
static BOOL grant_path(NSString *path) {
    NSString *why = nil;
    NSDictionary<NSString *, NSString *> *tokens =
        krw_sandbox_issue_tokens(@[path], logger(), &why);
    NSString *token = tokens[path];
    if (!token || sandbox_extension_consume(token.UTF8String) < 0) {
        line([NSString stringWithFormat:@"sandbox grant for %@ failed: %@",
              path.lastPathComponent, why ?: @"consume failed"]);
        return NO;
    }
    return YES;
}

static BOOL mark_gone(const char *cp) {
    errno = 0;
    return getxattr(cp, kFreeProfileXattr, NULL, 0, 0, XATTR_NOFOLLOW) < 0 && errno == ENOATTR;
}

// Remove the mark from one .app bundle. Only bundles under the app
// container root are touched; a temporary owner change is always restored
// and verified before success is reported.
static BOOL remove_mark(NSString *path, NSString *name) {
    NSString *standard = path.stringByStandardizingPath;
    if (![standard hasPrefix:[kBundleRoot stringByAppendingString:@"/"]] ||
        ![standard.pathExtension isEqualToString:@"app"]) {
        line([NSString stringWithFormat:@"%@: refused, not an installed .app bundle", name]);
        return NO;
    }
    const char *cp = path.fileSystemRepresentation;
    struct stat orig;
    if (lstat(cp, &orig) != 0 || !S_ISDIR(orig.st_mode)) {
        line([NSString stringWithFormat:@"%@: cannot stat bundle (errno %d)", name, errno]);
        return NO;
    }
    if (removexattr(cp, kFreeProfileXattr, XATTR_NOFOLLOW) == 0 || errno == ENOATTR) {
        line([NSString stringWithFormat:@"%@: mark removed", name]);
        return mark_gone(cp);
    }
    int firstErr = errno;
    if (grant_path(path) &&
        (removexattr(cp, kFreeProfileXattr, XATTR_NOFOLLOW) == 0 || errno == ENOATTR)) {
        line([NSString stringWithFormat:@"%@: mark removed (per-path grant)", name]);
        return mark_gone(cp);
    }
    // Bundle owned by someone else: take ownership in the APFS inode for
    // the one removexattr call, then put the original owner back.
    line([NSString stringWithFormat:@"%@: removexattr failed (errno %d), trying temporary owner change",
          name, firstErr]);
    NSString *why = nil;
    NSArray<NSString *> *changed =
        krw_apfs_take_ownership(@[path], getuid(), (gid_t)-1, logger(), &why);
    if (![changed containsObject:path]) {
        line([NSString stringWithFormat:@"%@: could not take ownership: %@", name, why ?: @"unknown"]);
        return NO;
    }
    errno = 0;
    int rc = removexattr(cp, kFreeProfileXattr, XATTR_NOFOLLOW);
    int rmErr = errno;
    if (rc != 0 && rmErr == ENOATTR) rc = 0;

    NSString *restoreWhy = nil;
    krw_apfs_take_ownership(@[path], orig.st_uid, orig.st_gid, logger(), &restoreWhy);
    struct stat after;
    BOOL restored = lstat(cp, &after) == 0 &&
                    after.st_uid == orig.st_uid && after.st_gid == orig.st_gid;
    BOOL gone = mark_gone(cp);
    line([NSString stringWithFormat:@"%@: removexattr rc=%d errno=%d, owner restored=%d, mark gone=%d",
          name, rc, rmErr, restored, gone]);
    if (rc == 0 && gone && restored) return YES;
    if (!restored)
        line([NSString stringWithFormat:@"%@: WARNING owner could not be verified restored (%@); restart and check the log",
              name, restoreWhy ?: @"stat mismatch"]);
    return NO;
}

// Sideloaded apps (embedded.mobileprovision present) and whether installd
// marked them. Mirrors lara_sideloaded_apps in Cyanide's lara_tools.m.
static NSArray<NSDictionary *> *sideloaded_apps(void) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSError *error = nil;
    NSArray<NSString *> *uuids = [fm contentsOfDirectoryAtPath:kBundleRoot error:&error];
    if (!uuids) {   // the broad token may not list the container root either
        grant_path(kBundleRoot);
        error = nil;
        uuids = [fm contentsOfDirectoryAtPath:kBundleRoot error:&error];
    }
    if (!uuids) {
        line([NSString stringWithFormat:@"cannot read %@: %@",
              kBundleRoot, error.localizedDescription ?: @"access denied"]);
        return nil;
    }
    NSMutableArray *apps = [NSMutableArray array];
    for (NSString *uuid in uuids) {
        NSString *container = [kBundleRoot stringByAppendingPathComponent:uuid];
        for (NSString *item in [fm contentsOfDirectoryAtPath:container error:nil]) {
            if (![item.pathExtension isEqualToString:@"app"]) continue;
            NSString *appPath = [container stringByAppendingPathComponent:item];
            if (![fm fileExistsAtPath:[appPath stringByAppendingPathComponent:@"embedded.mobileprovision"]])
                continue;
            NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:
                [appPath stringByAppendingPathComponent:@"Info.plist"]];
            NSString *name = [info[@"CFBundleDisplayName"] isKindOfClass:NSString.class]
                ? info[@"CFBundleDisplayName"] : item.stringByDeletingPathExtension;
            errno = 0;
            ssize_t size = getxattr(appPath.fileSystemRepresentation,
                                    kFreeProfileXattr, NULL, 0, 0, XATTR_NOFOLLOW);
            int marked = size >= 0 ? 1 : (errno == ENOATTR ? 0 : -1);
            [apps addObject:@{@"name": name, @"path": appPath, @"marked": @(marked)}];
        }
    }
    [apps sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        return [a[@"name"] localizedCaseInsensitiveCompare:b[@"name"]];
    }];
    return apps;
}

static void applimit_hook(void) {
    NSArray<NSDictionary *> *apps = sideloaded_apps();
    if (!apps) return;
    NSMutableArray<NSDictionary *> *marked = [NSMutableArray array];
    for (NSDictionary *app in apps)
        if ([app[@"marked"] intValue] != 0) [marked addObject:app];
    line([NSString stringWithFormat:@"%lu sideloaded app(s), %lu with the free-profile mark",
          (unsigned long)apps.count, (unsigned long)marked.count]);
    if (!marked.count) {
        line(@"nothing to remove: no app carries the mark");
        return;
    }
    int done = 0;
    for (NSDictionary *app in marked)
        if (remove_mark(app[@"path"], app[@"name"])) done++;
    line([NSString stringWithFormat:@"done: %d of %lu mark(s) removed",
          done, (unsigned long)marked.count]);
}

void applimit_present(UIViewController *host) {
    UIAlertController *a = [UIAlertController
        alertControllerWithTitle:T(@"Remove sideload limit")
        message:T(@"Removes installd's free-profile marks from sideloaded apps, so more than 3 can be installed with a free account. This opens a kernel session, like Inject. The 7-day signing expiry is unchanged, and marks come back when an app is reinstalled or refreshed.")
        preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:T(@"Remove marks")
        style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) {
        @synchronized (gLines = [NSMutableArray array]) {}
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            int rc = kernel_run(applimit_hook);
            if (rc) line(@"kernel session failed, see the [K] lines above");
            NSArray<NSString *> *lines;
            @synchronized (gLines) { lines = [gLines copy]; }
            dispatch_async(dispatch_get_main_queue(), ^{
                UIAlertController *done = [UIAlertController
                    alertControllerWithTitle:T(@"Remove sideload limit")
                    message:[lines componentsJoinedByString:@"\n"]
                    preferredStyle:UIAlertControllerStyleAlert];
                [done addAction:[UIAlertAction actionWithTitle:T(@"OK")
                    style:UIAlertActionStyleCancel handler:nil]];
                [host presentViewController:done animated:YES completion:nil];
            });
        });
    }]];
    [a addAction:[UIAlertAction actionWithTitle:T(@"Cancel")
        style:UIAlertActionStyleCancel handler:nil]];
    [host presentViewController:a animated:YES completion:nil];
}
