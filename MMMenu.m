#import <UIKit/UIKit.h>
#import <mach/mach.h>
#import <mach/mach_vm.h>
#import <mach-o/dyld.h>
#import <dlfcn.h>
#import <unistd.h>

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
    if (old.length > 8000) old = [old substringFromIndex:old.length - 8000];
    [[old stringByAppendingFormat:@"%@\n", s] writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

#define MAX_HITS 32768
static uintptr_t gHits[MAX_HITS];
static int gHitCount = 0;
static BOOL gFreezeOn = NO;
static int32_t gFreezeVal = 0;

static void scanFor(int32_t value) {
    int hits = 0;
    mach_vm_address_t addr = 0;
    mach_vm_size_t size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t ic;
    mach_port_t obj;
    const size_t CH = 1 << 20;
    uint8_t *buf = malloc(CH);
    if (!buf) return;
    while (hits < MAX_HITS) {
        ic = VM_REGION_BASIC_INFO_COUNT_64;
        kern_return_t kr = mach_vm_region(mach_task_self(), &addr, &size,
                                          VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &ic, &obj);
        if (kr != KERN_SUCCESS || size == 0) break;
        if ((info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE)) {
            mach_vm_address_t a = addr;
            mach_vm_size_t rem = size;
            while (rem > 0 && hits < MAX_HITS) {
                mach_vm_size_t chunk = rem > CH ? CH : rem;
                mach_vm_size_t got = 0;
                if (mach_vm_read_overwrite(mach_task_self(), a, chunk, (mach_vm_address_t)buf, &got) == KERN_SUCCESS && got >= 4) {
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
}

__attribute__((constructor)) static void start(void) {
    logEnv();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ build(); });
    [NSTimer scheduledTimerWithTimeInterval:0.25 repeats:YES block:^(NSTimer *t) {
        if (gFreezeOn && gHitCount > 0) writeHits(gFreezeVal);
    }];
}
