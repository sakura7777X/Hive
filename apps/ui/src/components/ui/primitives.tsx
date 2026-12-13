/**
 * Base components in the shadcn/ui style (source we own, Radix underneath), themed for
 * the deep-space console. Motion follows docs/frontend.md §4: press feedback 140 ms,
 * popovers/tooltips scale from their trigger, nothing animates on keyboard actions.
 */
import * as DialogPrimitive from "@radix-ui/react-dialog";
import * as DropdownPrimitive from "@radix-ui/react-dropdown-menu";
import * as PopoverPrimitive from "@radix-ui/react-popover";
import { Slot } from "@radix-ui/react-slot";
import * as SwitchPrimitive from "@radix-ui/react-switch";
import * as TabsPrimitive from "@radix-ui/react-tabs";
import * as TooltipPrimitive from "@radix-ui/react-tooltip";
import { type VariantProps, cva } from "class-variance-authority";
import { X } from "lucide-react";
import { type ComponentProps, type ReactNode, forwardRef } from "react";
import { cn } from "../../lib/utils";

// ---------------------------------------------------------------- Button

const buttonVariants = cva(
  "pressable inline-flex select-none items-center justify-center gap-2 whitespace-nowrap rounded-[10px] font-medium disabled:pointer-events-none disabled:opacity-45 [&_svg]:shrink-0",
  {
    variants: {
      variant: {
        primary: "bg-accent text-accent-fg hover:brightness-110 shadow-[0_0_0_1px_rgb(255_255_255/0.06)_inset]",
        secondary: "bg-surface-3 text-fg-1 hairline hover:bg-surface-4",
        ghost: "text-fg-2 hover:bg-surface-3 hover:text-fg-1",
        outline: "hairline text-fg-1 hover:bg-surface-3",
        danger: "bg-bad/12 text-bad hover:bg-bad/18",
      },
      size: {
        sm: "h-8 px-3 text-[13px] [&_svg]:size-3.5",
        md: "h-9 px-3.5 text-[13px] [&_svg]:size-4",
        lg: "h-11 px-5 text-sm [&_svg]:size-4",
        icon: "size-9 [&_svg]:size-4",
        "icon-sm": "size-7 rounded-[8px] [&_svg]:size-3.5",
      },
    },
    defaultVariants: { variant: "secondary", size: "md" },
  },
);

export interface ButtonProps extends ComponentProps<"button">, VariantProps<typeof buttonVariants> {
  asChild?: boolean;
}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(({ className, variant, size, asChild, ...props }, ref) => {
  const Comp = asChild ? Slot : "button";
  return <Comp ref={ref} className={cn(buttonVariants({ variant, size }), className)} {...props} />;
});
Button.displayName = "Button";

// ---------------------------------------------------------------- Card

export function Card({ className, ...props }: ComponentProps<"div">) {
  return <div className={cn("rounded-[14px] bg-surface-2 hairline shadow-card", className)} {...props} />;
}

export function CardHeader({ title, hint, action, className }: { title: ReactNode; hint?: ReactNode; action?: ReactNode; className?: string }) {
  return (
    <div className={cn("flex items-start justify-between gap-3 px-5 pt-4 pb-3", className)}>
      <div className="min-w-0">
        <h3 className="truncate text-[13px] font-semibold tracking-[0.01em] text-fg-1">{title}</h3>
        {hint ? <p className="mt-0.5 text-xs text-fg-3">{hint}</p> : null}
      </div>
      {action}
    </div>
  );
}

// ---------------------------------------------------------------- Badge

const badgeVariants = cva("inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-medium leading-4 tnum", {
  variants: {
    tone: {
      neutral: "bg-surface-3 text-fg-2",
      accent: "bg-accent-soft text-accent-text",
      ok: "bg-ok/12 text-ok",
      warn: "bg-warn/12 text-warn",
      bad: "bg-bad/12 text-bad",
    },
  },
  defaultVariants: { tone: "neutral" },
});

export function Badge({ className, tone, ...props }: ComponentProps<"span"> & VariantProps<typeof badgeVariants>) {
  return <span className={cn(badgeVariants({ tone }), className)} {...props} />;
}

// ---------------------------------------------------------------- Input

export const Input = forwardRef<HTMLInputElement, ComponentProps<"input">>(({ className, ...props }, ref) => (
  <input
    ref={ref}
    className={cn(
      "h-10 w-full rounded-[10px] bg-surface-1 px-3 text-sm text-fg-1 hairline placeholder:text-fg-4",
      "transition-[border-color,box-shadow] duration-150 focus:border-accent/60 focus:shadow-[0_0_0_3px_var(--accent-soft)] focus:outline-none",
      className,
    )}
    {...props}
  />
));
Input.displayName = "Input";

export const Textarea = forwardRef<HTMLTextAreaElement, ComponentProps<"textarea">>(({ className, ...props }, ref) => (
  <textarea
    ref={ref}
    className={cn(
      "min-h-24 w-full rounded-[10px] bg-surface-1 px-3 py-2.5 text-sm text-fg-1 hairline placeholder:text-fg-4",
      "transition-[border-color,box-shadow] duration-150 focus:border-accent/60 focus:shadow-[0_0_0_3px_var(--accent-soft)] focus:outline-none",
      className,
    )}
    {...props}
  />
));
Textarea.displayName = "Textarea";

// ---------------------------------------------------------------- Switch

export function Switch({ className, ...props }: ComponentProps<typeof SwitchPrimitive.Root>) {
  return (
    <SwitchPrimitive.Root
      className={cn(
        "relative inline-flex h-[22px] w-[38px] shrink-0 items-center rounded-full bg-surface-4 hairline",
        "transition-colors duration-200 data-[state=checked]:border-transparent data-[state=checked]:bg-accent disabled:opacity-45",
        className,
      )}
      {...props}
    >
      <SwitchPrimitive.Thumb
        className={cn(
          "pointer-events-none block size-[16px] translate-x-[2px] rounded-full bg-fg-1 shadow-sm",
          "transition-transform duration-200 [transition-timing-function:var(--ease-out)] data-[state=checked]:translate-x-[18px] data-[state=checked]:bg-accent-fg",
        )}
      />
    </SwitchPrimitive.Root>
  );
}

// ---------------------------------------------------------------- Tooltip

export const TooltipProvider = TooltipPrimitive.Provider;

export function Tip({ content, children, side = "top" }: { content: ReactNode; children: ReactNode; side?: "top" | "bottom" | "left" | "right" }) {
  return (
    <TooltipPrimitive.Root>
      <TooltipPrimitive.Trigger asChild>{children}</TooltipPrimitive.Trigger>
      <TooltipPrimitive.Portal>
        <TooltipPrimitive.Content
          side={side}
          sideOffset={6}
          className={cn(
            "z-50 max-w-72 rounded-[8px] bg-surface-4 px-2.5 py-1.5 text-xs text-fg-1 shadow-pop",
            "origin-[var(--radix-tooltip-content-transform-origin)] data-[state=delayed-open]:animate-[fade-up_140ms_var(--ease-out)]",
          )}
        >
          {content}
        </TooltipPrimitive.Content>
      </TooltipPrimitive.Portal>
    </TooltipPrimitive.Root>
  );
}

// ---------------------------------------------------------------- Dialog (modal stays centered)

export const Dialog = DialogPrimitive.Root;
export const DialogTrigger = DialogPrimitive.Trigger;
export const DialogClose = DialogPrimitive.Close;

export function DialogContent({ title, description, children, className }: { title: ReactNode; description?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <DialogPrimitive.Portal>
      <DialogPrimitive.Overlay className="fixed inset-0 z-50 bg-black/55 backdrop-blur-[2px] data-[state=open]:animate-[fade-up_180ms_var(--ease-out)]" />
      <DialogPrimitive.Content
        className={cn(
          "fixed top-1/2 left-1/2 z-50 w-[min(92vw,480px)] -translate-x-1/2 -translate-y-1/2 rounded-[16px] bg-surface-2 p-6 shadow-pop hairline",
          "data-[state=open]:animate-[dialog-in_220ms_var(--ease-out)]",
          className,
        )}
      >
        <div className="mb-4 pr-8">
          <DialogPrimitive.Title className="text-base font-semibold text-fg-1">{title}</DialogPrimitive.Title>
          {description ? <DialogPrimitive.Description className="mt-1 text-[13px] leading-relaxed text-fg-3">{description}</DialogPrimitive.Description> : null}
        </div>
        {children}
        <DialogPrimitive.Close asChild>
          <Button variant="ghost" size="icon-sm" className="absolute top-4 right-4" aria-label="关闭">
            <X />
          </Button>
        </DialogPrimitive.Close>
      </DialogPrimitive.Content>
    </DialogPrimitive.Portal>
  );
}

// ---------------------------------------------------------------- Popover & dropdown (origin-aware)

export const Popover = PopoverPrimitive.Root;
export const PopoverTrigger = PopoverPrimitive.Trigger;

export function PopoverContent({ className, align = "end", ...props }: ComponentProps<typeof PopoverPrimitive.Content>) {
  return (
    <PopoverPrimitive.Portal>
      <PopoverPrimitive.Content
        align={align}
        sideOffset={8}
        className={cn(
          "z-50 w-72 rounded-[12px] bg-surface-2 p-3 shadow-pop hairline",
          "origin-[var(--radix-popover-content-transform-origin)] data-[state=open]:animate-[pop-in_160ms_var(--ease-out)]",
          className,
        )}
        {...props}
      />
    </PopoverPrimitive.Portal>
  );
}

export const Dropdown = DropdownPrimitive.Root;
export const DropdownTrigger = DropdownPrimitive.Trigger;

export function DropdownContent({ className, align = "end", ...props }: ComponentProps<typeof DropdownPrimitive.Content>) {
  return (
    <DropdownPrimitive.Portal>
      <DropdownPrimitive.Content
        align={align}
        sideOffset={6}
        className={cn(
          "z-50 min-w-44 rounded-[12px] bg-surface-2 p-1 shadow-pop hairline",
          "origin-[var(--radix-dropdown-menu-content-transform-origin)] data-[state=open]:animate-[pop-in_150ms_var(--ease-out)]",
          className,
        )}
        {...props}
      />
    </DropdownPrimitive.Portal>
  );
}

export function DropdownItem({ className, danger, ...props }: ComponentProps<typeof DropdownPrimitive.Item> & { danger?: boolean }) {
  return (
    <DropdownPrimitive.Item
      className={cn(
        "flex cursor-default select-none items-center gap-2 rounded-[8px] px-2.5 py-2 text-[13px] outline-none [&_svg]:size-4",
        danger ? "text-bad data-[highlighted]:bg-bad/10" : "text-fg-2 data-[highlighted]:bg-surface-3 data-[highlighted]:text-fg-1",
        className,
      )}
      {...props}
    />
  );
}

export const DropdownSeparator = () => <DropdownPrimitive.Separator className="my-1 h-px bg-line" />;

// ---------------------------------------------------------------- Tabs (underline that slides)

export const Tabs = TabsPrimitive.Root;
export const TabsContent = TabsPrimitive.Content;

export function TabsList({ items, className }: { items: { value: string; label: ReactNode }[]; className?: string }) {
  return (
    <TabsPrimitive.List className={cn("flex gap-1 border-b border-line", className)}>
      {items.map((it) => (
        <TabsPrimitive.Trigger
          key={it.value}
          value={it.value}
          className={cn(
            "relative -mb-px px-3 py-2.5 text-[13px] font-medium text-fg-3 transition-colors duration-150 hover:text-fg-1",
            "after:absolute after:inset-x-3 after:bottom-0 after:h-[2px] after:rounded-full after:bg-accent after:opacity-0 after:transition-opacity after:duration-150",
            "data-[state=active]:text-fg-1 data-[state=active]:after:opacity-100",
          )}
        >
          {it.label}
        </TabsPrimitive.Trigger>
      ))}
    </TabsPrimitive.List>
  );
}

// ---------------------------------------------------------------- Segmented control

export function Segmented<T extends string>({ value, onChange, items, className }: { value: T; onChange: (v: T) => void; items: { value: T; label: ReactNode; icon?: ReactNode }[]; className?: string }) {
  return (
    <div role="radiogroup" className={cn("inline-flex rounded-[10px] bg-surface-3 p-0.5 hairline", className)}>
      {items.map((it) => {
        const active = it.value === value;
        return (
          <button
            key={it.value}
            role="radio"
            aria-checked={active}
            onClick={() => onChange(it.value)}
            className={cn(
              "pressable inline-flex h-7 items-center gap-1.5 rounded-[8px] px-2.5 text-[12px] font-medium [&_svg]:size-3.5",
              active ? "bg-surface-1 text-fg-1 shadow-sm" : "text-fg-3 hover:text-fg-1",
            )}
          >
            {it.icon}
            {it.label}
          </button>
        );
      })}
    </div>
  );
}

// ---------------------------------------------------------------- Skeleton & empty state

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn("animate-pulse rounded-[8px] bg-surface-3", className)} />;
}

export function Empty({ icon, title, hint, action }: { icon: ReactNode; title: ReactNode; hint?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 px-6 py-14 text-center">
      <div className="grid size-11 place-items-center rounded-[12px] bg-surface-3 text-fg-3 hairline [&_svg]:size-5">{icon}</div>
      <div>
        <p className="text-sm font-medium text-fg-1">{title}</p>
        {hint ? <p className="mt-1 max-w-80 text-[13px] leading-relaxed text-fg-3">{hint}</p> : null}
      </div>
      {action}
    </div>
  );
}

export function Label({ className, ...props }: ComponentProps<"label">) {
  return <label className={cn("mb-1.5 block text-xs font-medium text-fg-2", className)} {...props} />;
}
