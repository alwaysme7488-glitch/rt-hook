#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/kprobes.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("User");
MODULE_DESCRIPTION("Safe RT Hook for 4.19");

static char target_func[NAME_MAX] = "do_sys_open";

static int ret_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    unsigned long ret_val = regs_return_value(regs);
    pr_info("RT_HOOK: %s returned %lu\n", target_func, ret_val);
    return 0;
}

static struct kretprobe rt_krp = {
    .handler = ret_handler,
    .maxactive = 20,
};

static int __init rt_hook_init(void)
{
    int ret;
    rt_krp.kp.symbol_name = target_func;
    ret = register_kretprobe(&rt_krp);
    if (ret < 0) {
        pr_err("RT_HOOK: Failed (%d)\n", ret);
        return ret;
    }
    pr_info("RT_HOOK: Hooked %s\n", target_func);
    return 0;
}

static void __exit rt_hook_exit(void)
{
    unregister_kretprobe(&rt_krp);
    pr_info("RT_HOOK: Unhooked\n");
}

module_init(rt_hook_init);
module_exit(rt_hook_exit);
