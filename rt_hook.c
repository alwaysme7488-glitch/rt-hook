#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/cred.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("User");
MODULE_DESCRIPTION("RT Hook restricted to Copilot UID 10274");

#define TARGET_APP_UID 10274

static char target_func[NAME_MAX] = "__arm64_sys_openat";

static int ret_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    if (current_uid().val != TARGET_APP_UID)
        return 0;

    pr_info("RT_HOOK: Copilot (UID 10274) called %s -> %lu\n",
            target_func, regs_return_value(regs));
    return 0;
}

static struct kretprobe rt_krp = {
    .handler = ret_handler,
    .maxactive = 20,
};

static int __init rt_hook_init(void)
{
    rt_krp.kp.symbol_name = target_func;
    return register_kretprobe(&rt_krp);
}

static void __exit rt_hook_exit(void)
{
    unregister_kretprobe(&rt_krp);
}

module_init(rt_hook_init);
module_exit(rt_hook_exit);
