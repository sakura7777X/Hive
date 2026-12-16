/**
 * Base components in the shadcn/ui style (source we own, Radix underneath), in Hive's materials
 * (globals.css: satin cards, raised metal, recessed wells). Motion follows docs/frontend.md §4:
 * press feedback 140 ms, popovers/tooltips scale from their trigger and leave faster than they
 * come, nothing animates on keyboard actions.
 */
import * as DialogPrimitive from "@radix-ui/react-dialog";
import * as DropdownPrimitive from "@radix-ui/react-dropdown-menu";
import * as PopoverPrimitive from "@radix-ui/react-popover";
import { Slot } from "@radix-ui/react-slot";
import * as SwitchPrimitive from "@radix-ui/react-switch";
import * as TabsPrimitive from "@radix-ui/react-tabs";
import * as TooltipPrimitive from "@radix-ui/react-tooltip";
import { type VariantProps, cva } from "class-variance-authority";
import { ChevronDown, X } from "lucide-react";
import { type ComponentProps, type ReactNode, forwardRef } from "react";
import { cn } from "../../lib/utils";

// ---------------------------------------------------------------- Button

const buttonVariants = cva(
  "pressable inline-flex shrink-0 select-none items-center justify-center gap-2 whitespace-nowrap rounded-[10px] font-medium disabled:pointer-events-none disabled:opacity-45 [&_svg]:shrink-0",
  {
    variants: {
      variant: {
        primary: "metal font-semibold hover:brightness-[1.06] active:brightness-95",
        secondary: "raised text-fg-1 hover:brightness-[1.04] active:brightness-95",
        ghost: "text-fg-2 hover:bg-surface-3 hover:text-fg-1",
        outline: "border border-line-strong text-fg-1 hover:bg-surface-3",
        danger: "bg-bad/12 text-bad-ink hover:bg-bad/18",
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
  return <div className={cn("satin rounded-card", className)} {...props} />;
}

export function CardHeader({ title, hint, action, className }: { title: ReactNode; hint?: ReactNode; action?: ReactNode; className?: string }) {
  return (
    <div className={cn("flex flex-wrap items-start justify-between gap-3 px-5 pt-4 pb-3", className)}>
      <div className="min-w-0 flex-1 basis-24">
        <h3 className="truncate text-sm font-semibold text-fg-1">{title}</h3>
        {hint ? <p className="mt-0.5 text-xs leading-relaxed text-fg-3">{hint}</p> : null}
      </div>
      {action}
    </div>
  );
}

// ---------------------------------------------------------------- Badge

const badgeVariants = cva("inline-flex items-center gap-1 whitespace-nowrap rounded-full px-2 py-0.5 text-[11px] font-medium leading-4 tnum", {
  variants: {
    tone: {
      neutral: "bg-surface-4/70 text-fg-2",
      accent: "bg-accent-soft text-accent-text",
      ok: "bg-ok/12 text-ok-ink",
      warn: "bg-warn/12 text-warn-ink",
      bad: "bg-bad/12 text-bad-ink",
    },
  },
  defaultVariants: { tone: "neutral" },
});

export function Badge({ className, tone, ...props }: ComponentProps<"span"> & VariantProps<typeof badgeVariants>) {
  return <span className={cn(badgeVariants({ tone }), className)} {...props} />;
}

// ---------------------------------------------------------------- Fields

/** Recessed, and lit around the edge while it has the focus. */
const field =
  "rounded-[10px] border border-line-strong bg-surface-1 text-fg-1 shadow-[inset_0_1px_2px_var(--shade-1)] placeholder:text-fg-3 " +
  "tinted focus:border-accent/70 focus:shadow-[0_0_0_3px_var(--accent-soft)] focus:outline-none";

export const Input = forwardRef<HTMLInputElement, ComponentProps<"input">>(({ className, ...props }, ref) => (
  <input
    ref={ref}
    className={cn(
      "h-10 w-full px-3 text-sm",
      field,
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
      "min-h-24 w-full px-3 py-2.5 text-sm leading-relaxed",
      field,
      className,
    )}
    {...props}
  />
));
Textarea.displayName = "Textarea";

/** The system's own list (best on phones, reads well with screen readers) in our clothes. */
export function Select({ className, children, ...props }: ComponentProps<"select">) {
  return (
    <span className={cn("relative inline-flex min-w-0", className)}>
      <select
        className="raised pressable h-8 w-full min-w-0 appearance-none truncate rounded-[10px] pr-8 pl-3 text-[13px] text-fg-1 [&>option]:bg-surface-2 [&>option]:text-fg-1"
        {...props}
      >
        {children}
      </select>
      <ChevronDown aria-hidden className="pointer-events-none absolute top-1/2 right-2.5 size-3.5 -translate-y-1/2 text-fg-3" />
    </span>
  );
}

// ---------------------------------------------------------------- Switch

export function Switch({ className, ...props }: ComponentProps<typeof SwitchPrimitive.Root>) {
  return (
    <SwitchPrimitive.Root
      className={cn(
        "relative inline-flex h-[24px] w-[42px] shrink-0 items-center rounded-full bg-surface-4 shadow-[inset_0_1px_3px_var(--shade-2),inset_0_0_0_1px_var(--line)]",
        "data-[state=checked]:bg-[linear-gradient(180deg,var(--metal-hi),var(--metal-lo))] disabled:opacity-45",
        "after:absolute after:-inset-2.5 after:content-['']",
        className,
      )}
      {...props}
    >
      <SwitchPrimitive.Thumb
        className={cn(
          "pointer-events-none block size-[18px] translate-x-[3px] rounded-full bg-[linear-gradient(180deg,#ffffff,#ececef)] shadow-[0_1px_3px_rgb(0_0_0/0.35)] data-[state=checked]:bg-metal-fg data-[state=checked]:bg-none",
          "transition-transform duration-200 [transition-timing-function:var(--ease-out)] data-[state=checked]:translate-x-[21px]",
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
            "satin z-50 max-w-72 rounded-[9px] px-2.5 py-1.5 text-xs leading-relaxed text-fg-1 shadow-pop",
            "origin-[var(--radix-tooltip-content-transform-origin)] data-[state=delayed-open]:animate-[pop-in_140ms_var(--ease-out)]",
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
      <DialogPrimitive.Overlay className="fixed inset-0 z-50 bg-[rgb(14_14_18/0.42)] backdrop-blur-[3px] data-[state=closed]:animate-[fade-out_140ms_ease-out_forwards] data-[state=open]:animate-[fade-in_180ms_ease-out]" />
      <DialogPrimitive.Content
        className={cn(
          "satin fixed top-1/2 left-1/2 z-50 outline-none max-h-[88dvh] w-[min(92vw,480px)] -translate-x-1/2 -translate-y-1/2 overflow-y-auto rounded-[20px] p-6 shadow-pop",
          "data-[state=closed]:animate-[dialog-out_140ms_var(--ease-out)_forwards] data-[state=open]:animate-[dialog-in_220ms_var(--ease-out)]",
          className,
        )}
      >
        <div className="mb-4 pr-8">
          <DialogPrimitive.Title className="text-[17px] leading-snug font-semibold tracking-[-0.01em] text-fg-1">{title}</DialogPrimitive.Title>
          {description ? <DialogPrimitive.Description className="mt-1.5 text-[13px] leading-relaxed text-fg-2">{description}</DialogPrimitive.Description> : null}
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
          "satin z-50 w-72 max-w-[calc(100vw-1.5rem)] outline-none rounded-[14px] p-3 shadow-pop",
          "origin-[var(--radix-popover-content-transform-origin)] data-[state=closed]:animate-[pop-out_100ms_ease-out_forwards] data-[state=open]:animate-[pop-in_160ms_var(--ease-out)]",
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
          "satin z-50 min-w-44 rounded-[14px] p-1 shadow-pop",
          "origin-[var(--radix-dropdown-menu-content-transform-origin)] data-[state=closed]:animate-[pop-out_100ms_ease-out_forwards] data-[state=open]:animate-[pop-in_150ms_var(--ease-out)]",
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
        danger ? "text-bad-ink data-[highlighted]:bg-bad/10" : "text-fg-2 data-[highlighted]:bg-surface-3 data-[highlighted]:text-fg-1",
        className,
      )}
      {...props}
    />
  );
}

export const DropdownSeparator = () => <DropdownPrimitive.Separator className="my-1 h-px bg-line" />;

// ---------------------------------------------------------------- Tabs

export const Tabs = TabsPrimitive.Root;
export const TabsContent = TabsPrimitive.Content;

export function TabsList({ items, className }: { items: { value: string; label: ReactNode }[]; className?: string }) {
  return (
    <TabsPrimitive.List className={cn("flex gap-5 overflow-x-auto border-b border-line [scrollbar-width:none]", className)}>
      {items.map((it) => (
        <TabsPrimitive.Trigger
          key={it.value}
          value={it.value}
          className={cn(
            "relative shrink-0 rounded-[6px] py-2.5 text-[13px] font-medium whitespace-nowrap tinted text-fg-3 hover:text-fg-1 focus-visible:bg-accent-soft focus-visible:outline-none",
            "after:absolute after:inset-x-0 after:bottom-0 after:h-[2px] after:rounded-full after:bg-accent after:opacity-0 after:transition-opacity after:duration-150",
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

export function Segmented<T extends string>({ value, onChange, items, label, disabled, className }: { value: T; onChange: (v: T) => void; items: { value: T; label: ReactNode; icon?: ReactNode }[]; label: string; disabled?: boolean; className?: string }) {
  return (
    <div role="radiogroup" aria-label={label} className={cn("well inline-flex rounded-[11px] p-[3px]", className)}>
      {items.map((it) => {
        const active = it.value === value;
        return (
          <button
            key={it.value}
            // Not "submit", the default: inside a form a click would send it.
            type="button"
            role="radio"
            aria-checked={active}
            disabled={disabled}
            onClick={() => onChange(it.value)}
            className={cn(
              "pressable inline-flex h-7 flex-1 items-center justify-center gap-1.5 rounded-[8px] px-3 text-[12px] font-medium whitespace-nowrap disabled:opacity-60 [&_svg]:size-3.5",
              active ? "raised text-fg-1" : "text-fg-3 hover:text-fg-1",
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
  return (
    <div
      className={cn(
        "relative overflow-hidden rounded-[8px] bg-surface-3",
        "after:absolute after:inset-0 after:-translate-x-full after:animate-[glint_1.6s_ease-in-out_infinite] after:bg-[linear-gradient(100deg,transparent_20%,var(--sheen)_50%,transparent_80%)] after:opacity-60 after:content-['']",
        className,
      )}
    />
  );
}

export function Empty({ icon, title, hint, action }: { icon: ReactNode; title: ReactNode; hint?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 px-6 py-14 text-center">
      <div className="raised grid size-12 place-items-center rounded-[14px] text-fg-3 [&_svg]:size-5">{icon}</div>
      <div>
        <p className="text-sm font-medium text-fg-1">{title}</p>
        {hint ? <p className="mx-auto mt-1 max-w-80 text-[13px] leading-relaxed text-balance text-fg-3">{hint}</p> : null}
      </div>
      {action}
    </div>
  );
}

export function Label({ className, ...props }: ComponentProps<"label">) {
  return <label className={cn("mb-1.5 block text-xs font-medium text-fg-2", className)} {...props} />;
}
