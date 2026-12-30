#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <mach/mach.h>
#import <mach/vm_region.h>
#import <mach-o/dyld.h>
#import <Security/Security.h>
#import <dlfcn.h>
#import <unistd.h>
#import <netdb.h>
#import <sys/socket.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <string.h>

typedef struct __SecTask *SecTaskRef;
typedef struct __SecCode *SecCodeRef;
typedef struct __SecStaticCode *SecStaticCodeRef;
typedef struct __SecRequirement *SecRequirementRef;
typedef uint32_t SecCSFlags;

extern SecTaskRef SecTaskCreateFromSelf(CFAllocatorRef allocator);
extern CFTypeRef SecTaskCopyValueForEntitlement(SecTaskRef task, CFStringRef entitlement, CFErrorRef *error);

static UIWindow *gMenuWin;
static UIView *gPanel;
static CGPoint gMenuPos;
static UILabel *gHitsLabel;
static UITextField *gValField, *gNewField;
static UISwitch *gFreezeSw;
static NSMutableSet *gDnsSeen;
static volatile int gHookFired;

static void logLine(NSString *s) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *p = [docs stringByAppendingPathComponent:@"mm.log"];
    NSString *old = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil] ?: @"";
    if (old.length > 16000) old = [old substringFromIndex:old.length - 16000];
    [[old stringByAppendingFormat:@"%@\n", s] writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

typedef struct { const void *replacement; const void *replacee; } dyld_interpose_tuple;

static int (*orig_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
static int (*orig_connect)(int, const struct sockaddr *, socklen_t);
static CFTypeRef (*orig_SecTaskCopy)(SecTaskRef, CFStringRef, CFErrorRef *);
static OSStatus (*orig_SecCodeCopySelf)(SecCSFlags, SecCodeRef *);
static OSStatus (*orig_SecCodeCopySigningInfo)(SecCodeRef, SecCSFlags, CFDictionaryRef *);
static OSStatus (*orig_SecStaticCodeCreateWithPath)(CFURLRef, SecCSFlags, SecStaticCodeRef *);
static OSStatus (*orig_SecStaticCodeCheckValidity)(SecStaticCodeRef, SecCSFlags, SecRequirementRef);
static OSStatus (*orig_SecRequirementCreateWithString)(CFStringRef, SecCSFlags, SecRequirementRef *);

static int my_getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    gHookFired = 1;
    if (node && gDnsSeen) {
        NSString *h = [NSString stringWithUTF8String:node];
        if (h) {
            @synchronized (gDnsSeen) {
                if (![gDnsSeen containsObject:h]) {
                    [gDnsSeen addObject:h];
                    logLine([NSString stringWithFormat:@"DNS %@", h]);
                }
            }
        }
    }
    if (!orig_getaddrinfo) return -1;
    return orig_getaddrinfo(node, service, hints, res);
}

static int my_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    if (addr) {
        char buf[64] = {0};
        if (addr->sa_family == AF_INET) {
            const struct sockaddr_in *a = (const struct sockaddr_in *)addr;
            inet_ntop(AF_INET, &a->sin_addr, buf, sizeof(buf));
            logLine([NSString stringWithFormat:@"CONN %s:%d", buf, ntohs(a->sin_port)]);
        } else if (addr->sa_family == AF_INET6) {
            const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)addr;
            inet_ntop(AF_INET6, &a->sin6_addr, buf, sizeof(buf));
            logLine([NSString stringWithFormat:@"CONN6 [%s]:%d", buf, ntohs(a->sin6_port)]);
        }
    }
    if (!orig_connect) return -1;
    return orig_connect(fd, addr, len);
}

static CFTypeRef my_SecTaskCopy(SecTaskRef task, CFStringRef entitlement, CFErrorRef *error) {
    gHookFired = 2;
    if (entitlement) {
        NSString *k = (__bridge NSString *)entitlement;
        logLine([NSString stringWithFormat:@"SECTASK %@", k ?: @"?"]);
    }
    if (!orig_SecTaskCopy) return NULL;
    return orig_SecTaskCopy(task, entitlement, error);
}

static OSStatus my_SecCodeCopySelf(SecCSFlags flags, SecCodeRef *self) {
    logLine(@"SECCODE CopySelf");
    if (!orig_SecCodeCopySelf) return -1;
    return orig_SecCodeCopySelf(flags, self);
}

static OSStatus my_SecCodeCopySigningInfo(SecCodeRef code, SecCSFlags flags, CFDictionaryRef *info) {
    if (!orig_SecCodeCopySigningInfo) return -1;
    OSStatus st = orig_SecCodeCopySigningInfo(code, flags, info);
    if (info && *info) {
        NSDictionary *d = (__bridge NSDictionary *)*info;
        logLine([NSString stringWithFormat:@"SECCODE info id=%@ team=%@", d[@"identifier"] ?: @"-", d[@"teamidentifier"] ?: @"-"]);
    } else {
        logLine([NSString stringWithFormat:@"SECCODE info st=%d", (int)st]);
    }
    return st;
}

static OSStatus my_SecStaticCodeCreateWithPath(CFURLRef path, SecCSFlags flags, SecStaticCodeRef *staticCode) {
    logLine([NSString stringWithFormat:@"SECCODE createWithPath %@", (__bridge NSURL *)path]);
    if (!orig_SecStaticCodeCreateWithPath) return -1;
    return orig_SecStaticCodeCreateWithPath(path, flags, staticCode);
}

static OSStatus my_SecStaticCodeCheckValidity(SecStaticCodeRef code, SecCSFlags flags, SecRequirementRef req) {
    if (!orig_SecStaticCodeCheckValidity) return -1;
    OSStatus st = orig_SecStaticCodeCheckValidity(code, flags, req);
    logLine([NSString stringWithFormat:@"SECCODE checkValidity st=%d flags=%u", (int)st, (unsigned)flags]);
    return st;
}

static OSStatus my_SecRequirementCreateWithString(CFStringRef text, SecCSFlags flags, SecRequirementRef *req) {
    logLine([NSString stringWithFormat:@"SECCODE requirement %@", (__bridge NSString *)text]);
    if (!orig_SecRequirementCreateWithString) return -1;
    return orig_SecRequirementCreateWithString(text, flags, req);
}

static void installInterposes(void) {
    orig_getaddrinfo = dlsym(RTLD_DEFAULT, "getaddrinfo");
    orig_connect = dlsym(RTLD_DEFAULT, "connect");
    orig_SecTaskCopy = dlsym(RTLD_DEFAULT, "SecTaskCopyValueForEntitlement");
    orig_SecCodeCopySelf = dlsym(RTLD_DEFAULT, "SecCodeCopySelf");
    orig_SecCodeCopySigningInfo = dlsym(RTLD_DEFAULT, "SecCodeCopySigningInformation");
    orig_SecStaticCodeCreateWithPath = dlsym(RTLD_DEFAULT, "SecStaticCodeCreateWithPath");
    orig_SecStaticCodeCheckValidity = dlsym(RTLD_DEFAULT, "SecStaticCodeCheckValidity");
    orig_SecRequirementCreateWithString = dlsym(RTLD_DEFAULT, "SecRequirementCreateWithString");
    void *dyi = dlsym(RTLD_DEFAULT, "dyld_dynamic_interpose");
    logLine([NSString stringWithFormat:@"interpose dyi=%p code=%p", dyi, orig_SecCodeCopySelf]);
    if (!dyi) return;
    dyld_interpose_tuple t[8] = {
        { (const void *)&my_getaddrinfo, (const void *)orig_getaddrinfo },
        { (const void *)&my_connect, (const void *)orig_connect },
        { (const void *)&my_SecTaskCopy, (const void *)orig_SecTaskCopy },
        { (const void *)&my_SecCodeCopySelf, (const void *)orig_SecCodeCopySelf },
        { (const void *)&my_SecCodeCopySigningInfo, (const void *)orig_SecCodeCopySigningInfo },
        { (const void *)&my_SecStaticCodeCreateWithPath, (const void *)orig_SecStaticCodeCreateWithPath },
        { (const void *)&my_SecStaticCodeCheckValidity, (const void *)orig_SecStaticCodeCheckValidity },
        { (const void *)&my_SecRequirementCreateWithString, (const void *)orig_SecRequirementCreateWithString }
    };
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const struct mach_header *mh = _dyld_get_image_header(i);
        if (!mh) continue;
        ((void (*)(const struct mach_header *, const dyld_interpose_tuple *, size_t))dyi)(mh, t, 8);
    }
    logLine([NSString stringWithFormat:@"interpose applied to %u images", n]);

    gHookFired = 0;
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    struct addrinfo *res = NULL;
    int rc = getaddrinfo("localhost", NULL, &hints, &res);
    logLine([NSString stringWithFormat:@"selftest gai rc=%d hook=%d", rc, gHookFired]);
    if (res) freeaddrinfo(res);
}

static void hookReceiptURL(void) {
    Method m = class_getInstanceMethod(NSBundle.class, @selector(appStoreReceiptURL));
    if (!m) { logLine(@"no appStoreReceiptURL"); return; }
    IMP orig = method_getImplementation(m);
    method_setImplementation(m, imp_implementationWithBlock(^NSURL *(id self) {
        NSURL *u = ((NSURL *(*)(id, SEL))orig)(self, @selector(appStoreReceiptURL));
        NSString *p = u.path;
        if (p && [p hasSuffix:@"sandboxReceipt"]) {
            NSString *dir = [p stringByDeletingLastPathComponent];
            NSString *np = [dir stringByAppendingPathComponent:@"receipt"];
            if (![[NSFileManager defaultManager] fileExistsAtPath:np]) {
                [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
                [[@"MMDUMMYRECEIPT" dataUsingEncoding:NSUTF8StringEncoding] writeToFile:np atomically:YES];
            }
            static BOOL logged = NO;
            if (!logged) { logged = YES; logLine([NSString stringWithFormat:@"receiptURL -> %@", np]); }
            return [NSURL fileURLWithPath:np];
        }
        return u;
    }));
    logLine(@"receiptURL hooked");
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
    gDnsSeen = [NSMutableSet set];
    logEnv();
    logEnts();
    logKeychain();
    hookReceiptURL();
    installNetHooks();
    installInterposes();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ build(); });
    [NSTimer scheduledTimerWithTimeInterval:0.25 repeats:YES block:^(NSTimer *t) {
        if (gFreezeOn && gHitCount > 0) writeHits(gFreezeVal);
    }];
}
