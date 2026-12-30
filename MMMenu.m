#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <mach/mach.h>
#import <mach/vm_region.h>
#import <mach-o/dyld.h>
#import <Security/Security.h>
#import <dlfcn.h>
#import <unistd.h>
#import <fcntl.h>
#import <netdb.h>
#import <sys/socket.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <string.h>

typedef struct __SecTask *SecTaskRef;
extern SecTaskRef SecTaskCreateFromSelf(CFAllocatorRef allocator);
extern CFTypeRef SecTaskCopyValueForEntitlement(SecTaskRef task, CFStringRef entitlement, CFErrorRef *error);

static UIWindow *gMenuWin;
static UIView *gPanel;
static CGPoint gMenuPos;
static UILabel *gHitsLabel;
static UITextField *gValField, *gNewField;
static UISwitch *gFreezeSw;

static void logLine(NSString *s) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *p = [docs stringByAppendingPathComponent:@"mm.log"];
    NSString *old = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil] ?: @"";
    if (old.length > 20000) old = [old substringFromIndex:old.length - 20000];
    [[old stringByAppendingFormat:@"%@\n", s] writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

static void redirectOutput(void) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *p = [docs stringByAppendingPathComponent:@"out.log"];
    int fd = open(p.UTF8String, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) {
        dup2(fd, STDOUT_FILENO);
        dup2(fd, STDERR_FILENO);
        close(fd);
    }
    logLine(@"output redirected");
}

#pragma mark - ea class dump

static void dumpClass(Class c) {
    if (!c) return;
    const char *cn = class_getName(c);
    Class sup = class_getSuperclass(c);
    logLine([NSString stringWithFormat:@"== %s : %s", cn, sup ? class_getName(sup) : "nil"]);
    unsigned int n = 0;
    Method *ms = class_copyMethodList(c, &n);
    for (unsigned int i = 0; i < n && i < 20; i++)
        logLine([NSString stringWithFormat:@"  - %@", NSStringFromSelector(method_getName(ms[i]))]);
    free(ms);
    Class mc = object_getClass(c);
    ms = class_copyMethodList(mc, &n);
    for (unsigned int i = 0; i < n && i < 20; i++)
        logLine([NSString stringWithFormat:@"  + %@", NSStringFromSelector(method_getName(ms[i]))]);
    free(ms);
}

static void dumpEaClasses(void) {
    int n = objc_getClassList(NULL, 0);
    if (n <= 0) return;
    __unsafe_unretained Class *cls = (__unsafe_unretained Class *)malloc(sizeof(Class) * n);
    if (!cls) return;
    n = objc_getClassList(cls, n);
    int done = 0;
    for (int i = 0; i < n; i++) {
        const char *nm = class_getName(cls[i]);
        if (!nm) continue;
        if (strncmp(nm, "Eadp", 4) == 0 ||
            strcmp(nm, "PegasusKit.GRPCClient") == 0 ||
            strcmp(nm, "GRPCURLSessionTransportInternal.URLSessionTransport") == 0) {
            dumpClass(cls[i]);
            done++;
        }
    }
    logLine([NSString stringWithFormat:@"DUMP classes=%d", done]);
    free((void *)cls);
}

#pragma mark - receipt

static void hookReceiptURL(void) {
    Method m = class_getInstanceMethod(NSBundle.class, @selector(appStoreReceiptURL));
    if (!m) { logLine(@"no appStoreReceiptURL"); return; }
    IMP orig = method_getImplementation(m);
    method_setImplementation(m, imp_implementationWithBlock(^NSURL *(id self) {
        NSURL *u = ((NSURL *(*)(id, SEL))orig)(self, @selector(appStoreReceiptURL));
        NSString *p = u.path;
        if (p && [p hasSuffix:@"sandboxReceipt"]) {
            NSString *np = [[p stringByDeletingLastPathComponent] stringByAppendingPathComponent:@"receipt"];
            if ([[NSFileManager defaultManager] fileExistsAtPath:np]) {
                static BOOL logged = NO;
                if (!logged) { logged = YES; logLine([NSString stringWithFormat:@"receiptURL -> %@", np]); }
                return [NSURL fileURLWithPath:np];
            }
        }
        return u;
    }));
    logLine(@"receiptURL hooked");
}

static void logReceipt(void) {
    NSURL *u = NSBundle.mainBundle.appStoreReceiptURL;
    NSData *d = u ? [NSData dataWithContentsOfURL:u] : nil;
    logLine([NSString stringWithFormat:@"receipt url=%@ exists=%d size=%lu",
             u.path ?: @"(nil)",
             u.path ? (int)[[NSFileManager defaultManager] fileExistsAtPath:u.path] : 0,
             (unsigned long)d.length]);
}

#pragma mark - devicecheck / app attest

static void hookDeviceCheck(void) {
    dlopen("/System/Library/Frameworks/DeviceCheck.framework/DeviceCheck", RTLD_LAZY);

    Class dc = NSClassFromString(@"DCAppAttestService");
    if (dc) {
        Method m = class_getClassMethod(dc, @selector(isSupported));
        if (m) {
            IMP orig = method_getImplementation(m);
            method_setImplementation(m, imp_implementationWithBlock(^BOOL(id me) {
                BOOL r = ((BOOL (*)(id, SEL))orig)(me, @selector(isSupported));
                static BOOL once = NO;
                if (!once) { once = YES; logLine([NSString stringWithFormat:@"appattest isSupported=%d", r]); }
                return r;
            }));
        }
        Method g = class_getInstanceMethod(dc, @selector(generateKeyWithCompletionHandler:));
        if (g) {
            IMP orig = method_getImplementation(g);
            method_setImplementation(g, imp_implementationWithBlock(^(id me, id ch) {
                logLine(@"appattest generateKey called");
                void (^w)(NSString *, NSError *) = ^(NSString *k, NSError *e) {
                    logLine([NSString stringWithFormat:@"appattest key=%@ err=%ld", k ?: @"-", (long)e.code]);
                    if (ch) ((void (^)(NSString *, NSError *))ch)(k, e);
                };
                ((void (*)(id, SEL, id))orig)(me, @selector(generateKeyWithCompletionHandler:), w);
            }));
        }
        Method a = class_getInstanceMethod(dc, @selector(attestKey:clientDataHash:completionHandler:));
        if (a) {
            IMP orig = method_getImplementation(a);
            method_setImplementation(a, imp_implementationWithBlock(^(id me, NSString *keyId, NSData *hash, id ch) {
                logLine([NSString stringWithFormat:@"appattest attest key=%@ len=%lu", keyId ?: @"-", (unsigned long)hash.length]);
                void (^w)(NSData *, NSError *) = ^(NSData *att, NSError *e) {
                    logLine([NSString stringWithFormat:@"appattest attest len=%lu err=%ld", (unsigned long)att.length, (long)e.code]);
                    if (ch) ((void (^)(NSData *, NSError *))ch)(att, e);
                };
                ((void (*)(id, SEL, NSString *, NSData *, id))orig)(me, @selector(attestKey:clientDataHash:completionHandler:), keyId, hash, w);
            }));
        }
        logLine(@"appattest hooks installed");
    } else {
        logLine(@"DCAppAttestService missing");
    }

    Class dcd = NSClassFromString(@"DCDevice");
    if (dcd) {
        Method s = class_getClassMethod(dcd, @selector(isSupported));
        if (s) {
            IMP orig = method_getImplementation(s);
            method_setImplementation(s, imp_implementationWithBlock(^BOOL(id me) {
                BOOL r = ((BOOL (*)(id, SEL))orig)(me, @selector(isSupported));
                static BOOL once = NO;
                if (!once) { once = YES; logLine([NSString stringWithFormat:@"dcdevice isSupported=%d", r]); }
                return r;
            }));
        }
        Method t = class_getInstanceMethod(dcd, @selector(generateTokenWithCompletionHandler:));
        if (t) {
            IMP orig = method_getImplementation(t);
            method_setImplementation(t, imp_implementationWithBlock(^(id me, id ch) {
                logLine(@"dcdevice generateToken called");
                void (^w)(NSData *, NSError *) = ^(NSData *tok, NSError *e) {
                    logLine([NSString stringWithFormat:@"dcdevice token len=%lu err=%ld", (unsigned long)tok.length, (long)e.code]);
                    if (ch) ((void (^)(NSData *, NSError *))ch)(tok, e);
                };
                ((void (*)(id, SEL, id))orig)(me, @selector(generateTokenWithCompletionHandler:), w);
            }));
        }
        logLine(@"dcdevice hooks installed");
    } else {
        logLine(@"DCDevice missing");
    }
}

static void logEnv(void) {
    uint32_t n = _dyld_image_count();
    BOOL unity = NO;
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm && strstr(nm, "UnityFramework")) unity = YES;
    }
    BOOL il2 = dlsym(RTLD_DEFAULT, "il2cpp_domain_get") != NULL;
    NSDictionary *info = NSBundle.mainBundle.infoDictionary;
    logLine([NSString stringWithFormat:@"env images=%u unity=%d il2cpp=%d bundle=%@ ver=%@ exe=%@",
             n, unity, il2, info[@"CFBundleIdentifier"], info[@"CFBundleShortVersionString"], info[@"CFBundleExecutable"]]);
    logLine([NSString stringWithFormat:@"idfv=%@", UIDevice.currentDevice.identifierForVendor.UUIDString ?: @"-"]);
}

static void logEnts(void) {
    SecTaskRef t = SecTaskCreateFromSelf(kCFAllocatorDefault);
    if (!t) { logLine(@"sectask fail"); return; }
    const char *keys[] = { "application-identifier", "keychain-access-groups", "aps-environment",
                           "com.apple.developer.game-center", "com.apple.developer.applesignin",
                           "com.apple.developer.associated-domains", "get-task-allow",
                           "com.apple.developer.team-identifier" };
    for (int i = 0; i < 8; i++) {
        CFStringRef k = (__bridge CFStringRef)[NSString stringWithUTF8String:keys[i]];
        CFTypeRef v = SecTaskCopyValueForEntitlement(t, k, NULL);
        logLine([NSString stringWithFormat:@"ent %s = %@", keys[i], v ? (__bridge id)v : @"(null)"]);
        if (v) CFRelease(v);
    }
    CFRelease((CFTypeRef)t);
}

static void logKeychain(void) {
    NSDictionary *q = @{ (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
                         (__bridge id)kSecAttrService: @"mmtest",
                         (__bridge id)kSecAttrAccount: @"mmtest",
                         (__bridge id)kSecValueData: [@"x" dataUsingEncoding:NSUTF8StringEncoding] };
    SecItemDelete((__bridge CFDictionaryRef)q);
    OSStatus st = SecItemAdd((__bridge CFDictionaryRef)q, NULL);
    logLine([NSString stringWithFormat:@"keychain add=%d", (int)st]);
}

static BOOL hasStamina(NSData *d) {
    if (!d || d.length == 0) return NO;
    NSUInteger n = d.length > 6000 ? 6000 : d.length;
    NSData *sub = [d subdataWithRange:NSMakeRange(0, n)];
    NSString *s = [[NSString alloc] initWithData:sub encoding:NSUTF8StringEncoding];
    if (!s) s = [[NSString alloc] initWithData:sub encoding:NSISOLatin1StringEncoding];
    return s && [s rangeOfString:@"stamina" options:NSCaseInsensitiveSearch].location != NSNotFound;
}

static NSString *snippet(NSData *d) {
    if (!d || d.length == 0) return @"";
    NSUInteger n = d.length > 6000 ? 6000 : d.length;
    NSData *sub = [d subdataWithRange:NSMakeRange(0, n)];
    NSString *s = [[NSString alloc] initWithData:sub encoding:NSUTF8StringEncoding];
    if (!s) s = [[NSString alloc] initWithData:sub encoding:NSISOLatin1StringEncoding];
    if (!s) return @"(bin)";
    NSRange r = [s rangeOfString:@"stamina" options:NSCaseInsensitiveSearch];
    if (r.location == NSNotFound) r = NSMakeRange(0, s.length > 200 ? 200 : s.length);
    NSUInteger start = r.location > 160 ? r.location - 160 : 0;
    NSUInteger len = s.length - start;
    if (len > 360) len = 360;
    return [s substringWithRange:NSMakeRange(start, len)];
}

static BOOL eaHost(NSString *h) {
    return [h containsString:@"centech"] || [h containsString:@"glulive"] ||
           [h containsString:@"gluops"] || [h containsString:@"ea.com"] || [h containsString:@"ea-mct"];
}

static void logTraffic(NSString *tag, NSString *host, NSString *path) {
    if (!path) path = @"";
    if (path.length > 90) path = [path substringToIndex:90];
    logLine([NSString stringWithFormat:@"%@ %@%@", tag, host ?: @"", path]);
}

#define MAX_HITS 32768
static uintptr_t gHits[MAX_HITS];
static int gHitCount = 0;
static BOOL gFreezeOn = NO;
static int32_t gFreezeVal = 0;

static void scanFor(int32_t value) {
    int hits = 0;
    vm_address_t addr = 0;
    vm_size_t size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t ic;
    mach_port_t obj;
    const size_t CH = 1 << 20;
    uint8_t *buf = malloc(CH);
    if (!buf) return;
    while (hits < MAX_HITS) {
        ic = VM_REGION_BASIC_INFO_COUNT_64;
        kern_return_t kr = vm_region_64(mach_task_self(), &addr, &size,
                                        VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &ic, &obj);
        if (kr != KERN_SUCCESS || size == 0) break;
        if ((info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE)) {
            vm_address_t a = addr;
            vm_size_t rem = size;
            while (rem > 0 && hits < MAX_HITS) {
                vm_size_t chunk = rem > CH ? CH : rem;
                vm_size_t got = 0;
                if (vm_read_overwrite(mach_task_self(), a, chunk, (vm_address_t)buf, &got) == KERN_SUCCESS && got >= 4) {
                    for (size_t off = 0; off + 4 <= got; off += 4) {
                        int32_t v;
                        memcpy(&v, buf + off, 4);
                        if (v == value) {
                            gHits[hits++] = (uintptr_t)(a + off);
                            if (hits >= MAX_HITS) break;
                        }
                    }
                }
                a += chunk;
                rem -= chunk;
            }
        }
        addr += size;
    }
    free(buf);
    gHitCount = hits;
    logLine([NSString stringWithFormat:@"scan value=%d hits=%d", value, hits]);
}

static void filterHits(int32_t value) {
    int w = 0;
    for (int i = 0; i < gHitCount; i++) {
        int32_t v = *(volatile int32_t *)gHits[i];
        if (v == value) gHits[w++] = gHits[i];
    }
    gHitCount = w;
    logLine([NSString stringWithFormat:@"filter value=%d hits=%d", value, w]);
}

static void writeHits(int32_t value) {
    for (int i = 0; i < gHitCount; i++)
        *(volatile int32_t *)gHits[i] = value;
    logLine([NSString stringWithFormat:@"write %d -> %d addrs", value, gHitCount]);
}

@interface MMM : NSObject
@end
@implementation MMM
- (void)toggle:(id)s {
    dispatch_async(dispatch_get_main_queue(), ^{ gPanel.hidden = !gPanel.hidden; });
}
- (void)pan:(UIPanGestureRecognizer *)g {
    CGPoint t = [g translationInView:nil];
    gMenuPos.x += t.x;
    gMenuPos.y += t.y;
    gMenuWin.frame = CGRectMake(gMenuPos.x, gMenuPos.y, 320, 240);
    [g setTranslation:CGPointZero inView:nil];
}
- (void)scanTapped:(id)s {
    int32_t v = [gValField.text intValue];
    gHitsLabel.text = @"scanning...";
    dispatch_async(dispatch_get_global_queue(0, 0), ^{
        scanFor(v);
        dispatch_async(dispatch_get_main_queue(), ^{
            gHitsLabel.text = [NSString stringWithFormat:@"hits: %d", gHitCount];
        });
    });
}
- (void)nextTapped:(id)s {
    int32_t v = [gValField.text intValue];
    dispatch_async(dispatch_get_global_queue(0, 0), ^{
        filterHits(v);
        dispatch_async(dispatch_get_main_queue(), ^{
            gHitsLabel.text = [NSString stringWithFormat:@"hits: %d", gHitCount];
        });
    });
}
- (void)writeTapped:(id)s {
    int32_t v = [gNewField.text intValue];
    gFreezeVal = v;
    writeHits(v);
    gHitsLabel.text = [NSString stringWithFormat:@"hits: %d (wrote %d)", gHitCount, v];
}
- (void)clearTapped:(id)s {
    gHitCount = 0;
    gHitsLabel.text = @"hits: 0";
}
- (void)freezeChanged:(UISwitch *)sw {
    gFreezeOn = sw.isOn;
    gFreezeVal = [gNewField.text intValue];
    logLine([NSString stringWithFormat:@"freeze=%d val=%d", gFreezeOn, gFreezeVal]);
}
@end
static MMM *gTarget;

#pragma mark - network log

@interface MMDlg : NSProxy
{
    id _t;
}
+ (instancetype)wrap:(id)t;
@end
@implementation MMDlg
+ (instancetype)wrap:(id)t {
    MMDlg *w = [MMDlg alloc];
    w->_t = t;
    return w;
}
- (BOOL)respondsToSelector:(SEL)s { return [_t respondsToSelector:s]; }
- (BOOL)conformsToProtocol:(Protocol *)p { return [_t conformsToProtocol:p]; }
- (BOOL)isKindOfClass:(Class)c { return [_t isKindOfClass:c]; }
- (BOOL)isMemberOfClass:(Class)c { return [_t isMemberOfClass:c]; }
- (id)methodSignatureForSelector:(SEL)s { return [_t methodSignatureForSelector:s]; }
- (void)forwardInvocation:(NSInvocation *)inv { [inv invokeWithTarget:_t]; }

- (void)URLSession:(NSURLSession *)s dataTask:(NSURLSessionDataTask *)t didReceiveData:(NSData *)d {
    NSString *h = t.originalRequest.URL.host ?: @"";
    if (eaHost(h))
        logLine([NSString stringWithFormat:@"EABODY %@ :: %@", t.originalRequest.URL.path ?: @"", snippet(d)]);
    else if (hasStamina(d))
        logLine([NSString stringWithFormat:@"RESP %@ :: %@", t.originalRequest.URL.path ?: @"", snippet(d)]);
    if ([_t respondsToSelector:_cmd]) [_t URLSession:s dataTask:t didReceiveData:d];
}

- (void)URLSession:(NSURLSession *)s task:(NSURLSessionTask *)t didCompleteWithError:(NSError *)e {
    NSHTTPURLResponse *r = (NSHTTPURLResponse *)t.response;
    logLine([NSString stringWithFormat:@"RESP %ld %@%@%@", (long)r.statusCode,
             t.originalRequest.URL.host ?: @"", t.originalRequest.URL.path ?: @"",
             e ? [NSString stringWithFormat:@" ERR %ld", (long)e.code] : @""]);
    if ([_t respondsToSelector:_cmd]) [_t URLSession:s task:t didCompleteWithError:e];
}
@end

static void logReq(NSURLRequest *req, NSData *body) {
    if (!req) return;
    NSData *b = body ?: req.HTTPBody;
    NSString *p = req.URL.path ?: @"";
    logTraffic([NSString stringWithFormat:@"REQ %@", req.HTTPMethod ?: @"?"], req.URL.host, p);
    if (hasStamina(b))
        logLine([NSString stringWithFormat:@"REQBODY %@ :: %@", p, snippet(b)]);
}

static IMP o_ch, o_del, o_plain, o_up, o_upd, o_sess;

static id h_ch(id self, SEL _cmd, NSURLRequest *req, void (^ch)(NSData *, NSURLResponse *, NSError *)) {
    logReq(req, nil);
    void (^wrap)(NSData *, NSURLResponse *, NSError *) = ^(NSData *d, NSURLResponse *r, NSError *e) {
        NSHTTPURLResponse *hr = (NSHTTPURLResponse *)r;
        NSString *h = req.URL.host ?: @"";
        logLine([NSString stringWithFormat:@"RESP %ld %@%@%@", (long)hr.statusCode, h, req.URL.path ?: @"",
                 e ? [NSString stringWithFormat:@" ERR %ld", (long)e.code] : @""]);
        if (eaHost(h))
            logLine([NSString stringWithFormat:@"EABODY %@ :: %@", req.URL.path ?: @"", snippet(d)]);
        else if (hasStamina(d))
            logLine([NSString stringWithFormat:@"RESPBODY %@ :: %@", req.URL.path ?: @"", snippet(d)]);
        if (ch) ch(d, r, e);
    };
    return ((id (*)(id, SEL, NSURLRequest *, void (^)(NSData *, NSURLResponse *, NSError *)))o_ch)(self, _cmd, req, wrap);
}
static id h_del(id self, SEL _cmd, NSURLRequest *req, id del) {
    logReq(req, nil);
    return ((id (*)(id, SEL, NSURLRequest *, id))o_del)(self, _cmd, req, del);
}
static id h_plain(id self, SEL _cmd, NSURLRequest *req) {
    logReq(req, nil);
    return ((id (*)(id, SEL, NSURLRequest *))o_plain)(self, _cmd, req);
}
static id h_up(id self, SEL _cmd, NSURLRequest *req, NSData *data) {
    logReq(req, data);
    return ((id (*)(id, SEL, NSURLRequest *, NSData *))o_up)(self, _cmd, req, data);
}
static id h_upd(id self, SEL _cmd, NSURLRequest *req, NSData *data, id del) {
    logReq(req, data);
    return ((id (*)(id, SEL, NSURLRequest *, NSData *, id))o_upd)(self, _cmd, req, data, del);
}
static id h_sess(id self, SEL _cmd, NSURLSessionConfiguration *cfg, id del, NSOperationQueue *q) {
    id d = del ? [MMDlg wrap:del] : del;
    return ((id (*)(id, SEL, NSURLSessionConfiguration *, id, NSOperationQueue *))o_sess)(self, _cmd, cfg, d, q);
}

static void swizzle(Class c, SEL sel, IMP repl, IMP *store) {
    Method m = class_getInstanceMethod(c, sel);
    if (!m) return;
    *store = method_getImplementation(m);
    method_setImplementation(m, repl);
}
static void swizzleClass(Class c, SEL sel, IMP repl, IMP *store) {
    Method m = class_getClassMethod(c, sel);
    if (!m) return;
    *store = method_getImplementation(m);
    method_setImplementation(m, repl);
}

static void installNetHooks(void) {
    swizzle(NSURLSession.class, @selector(dataTaskWithRequest:completionHandler:), (IMP)h_ch, &o_ch);
    swizzle(NSURLSession.class, @selector(dataTaskWithRequest:delegate:), (IMP)h_del, &o_del);
    swizzle(NSURLSession.class, @selector(dataTaskWithRequest:), (IMP)h_plain, &o_plain);
    swizzle(NSURLSession.class, @selector(uploadTaskWithRequest:fromData:), (IMP)h_up, &o_up);
    swizzle(NSURLSession.class, @selector(uploadTaskWithRequest:fromData:delegate:), (IMP)h_upd, &o_upd);
    swizzleClass(NSURLSession.class, @selector(sessionWithConfiguration:delegate:delegateQueue:), (IMP)h_sess, &o_sess);
    logLine(@"net hooks installed");
}

static UIWindowScene *activeScene(void) {
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
        if (s.activationState == UISceneActivationStateForegroundActive &&
            [s isKindOfClass:UIWindowScene.class])
            return (UIWindowScene *)s;
    }
    return nil;
}

static UITextField *mkField(CGRect r, NSString *ph) {
    UITextField *f = [[UITextField alloc] initWithFrame:r];
    f.backgroundColor = [UIColor colorWithWhite:1 alpha:0.15];
    f.textColor = [UIColor whiteColor];
    f.placeholder = ph;
    f.keyboardType = UIKeyboardTypeNumberPad;
    f.font = [UIFont systemFontOfSize:14];
    f.borderStyle = UITextBorderStyleRoundedRect;
    return f;
}

static UIButton *mkBtn(CGRect r, NSString *t, SEL sel) {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    b.frame = r;
    [b setTitle:t forState:UIControlStateNormal];
    b.backgroundColor = [UIColor colorWithWhite:1 alpha:0.18];
    [b setTitleColor:[UIColor colorWithRed:0.2 green:1 blue:0.4 alpha:1] forState:UIControlStateNormal];
    [b addTarget:gTarget action:sel forControlEvents:UIControlEventTouchUpInside];
    return b;
}

static int gTries;

static void build(void) {
    UIWindowScene *sc = activeScene();
    if (!sc) {
        if (gTries++ < 60)
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ build(); });
        return;
    }
    gMenuPos = CGPointMake(10, 60);
    gTarget = [MMM new];
    gMenuWin = [[UIWindow alloc] initWithWindowScene:sc];
    gMenuWin.windowLevel = UIWindowLevelAlert + 101;
    gMenuWin.backgroundColor = UIColor.clearColor;
    gMenuWin.frame = CGRectMake(gMenuPos.x, gMenuPos.y, 320, 240);
    gMenuWin.rootViewController = [UIViewController new];
    gMenuWin.hidden = NO;

    UIButton *m = [UIButton buttonWithType:UIButtonTypeSystem];
    m.frame = CGRectMake(0, 0, 44, 44);
    m.backgroundColor = [UIColor colorWithWhite:0 alpha:0.8];
    [m setTitle:@"M" forState:UIControlStateNormal];
    [m setTitleColor:UIColor.greenColor forState:UIControlStateNormal];
    [m addTarget:gTarget action:@selector(toggle:) forControlEvents:UIControlEventTouchUpInside];
    [gMenuWin.rootViewController.view addSubview:m];
    [m addGestureRecognizer:[[UIPanGestureRecognizer alloc] initWithTarget:gTarget action:@selector(pan:)]];

    gPanel = [[UIView alloc] initWithFrame:CGRectMake(44, 0, 276, 240)];
    gPanel.backgroundColor = [UIColor colorWithWhite:0 alpha:0.85];
    gPanel.hidden = YES;
    [gMenuWin.rootViewController.view addSubview:gPanel];

    UILabel *l1 = [[UILabel alloc] initWithFrame:CGRectMake(8, 8, 80, 22)];
    l1.text = @"Stamina";
    l1.textColor = [UIColor whiteColor];
    l1.font = [UIFont systemFontOfSize:13];
    [gPanel addSubview:l1];
    gValField = mkField(CGRectMake(92, 6, 90, 28), @"value");
    [gPanel addSubview:gValField];

    [gPanel addSubview:mkBtn(CGRectMake(8, 42, 80, 32), @"SCAN", @selector(scanTapped:))];
    [gPanel addSubview:mkBtn(CGRectMake(96, 42, 80, 32), @"NEXT", @selector(nextTapped:))];
    [gPanel addSubview:mkBtn(CGRectMake(184, 42, 80, 32), @"CLEAR", @selector(clearTapped:))];

    gHitsLabel = [[UILabel alloc] initWithFrame:CGRectMake(8, 80, 260, 22)];
    gHitsLabel.text = @"hits: 0";
    gHitsLabel.textColor = [UIColor colorWithRed:0.2 green:1 blue:0.4 alpha:1];
    gHitsLabel.font = [UIFont systemFontOfSize:13];
    [gPanel addSubview:gHitsLabel];

    UILabel *l2 = [[UILabel alloc] initWithFrame:CGRectMake(8, 112, 80, 22)];
    l2.text = @"New";
    l2.textColor = [UIColor whiteColor];
    l2.font = [UIFont systemFontOfSize:13];
    [gPanel addSubview:l2];
    gNewField = mkField(CGRectMake(92, 110, 90, 28), @"new");
    [gPanel addSubview:gNewField];

    [gPanel addSubview:mkBtn(CGRectMake(8, 148, 110, 34), @"WRITE", @selector(writeTapped:))];

    gFreezeSw = [[UISwitch alloc] initWithFrame:CGRectMake(140, 148, 51, 31)];
    gFreezeSw.transform = CGAffineTransformMakeScale(0.72, 0.72);
    gFreezeSw.onTintColor = [UIColor colorWithRed:0.0 green:0.85 blue:0.35 alpha:1.0];
    [gFreezeSw addTarget:gTarget action:@selector(freezeChanged:) forControlEvents:UIControlEventValueChanged];
    [gPanel addSubview:gFreezeSw];
    UILabel *l3 = [[UILabel alloc] initWithFrame:CGRectMake(196, 152, 70, 22)];
    l3.text = @"FREEZE";
    l3.textColor = [UIColor whiteColor];
    l3.font = [UIFont systemFontOfSize:13];
    [gPanel addSubview:l3];
}

__attribute__((constructor)) static void start(void) {
    redirectOutput();
    logEnv();
    dumpEaClasses();
    logEnts();
    logKeychain();
    hookReceiptURL();
    logReceipt();
    hookDeviceCheck();
    installNetHooks();
    logLine(@"ctor done");
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ build(); });
    [NSTimer scheduledTimerWithTimeInterval:0.25 repeats:YES block:^(NSTimer *t) {
        if (gFreezeOn && gHitCount > 0) writeHits(gFreezeVal);
    }];
}
