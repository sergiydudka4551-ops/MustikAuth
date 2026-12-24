package me.mustik.auth;

import io.papermc.paper.event.player.AsyncChatEvent;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import org.bukkit.Bukkit;
import org.bukkit.Location;
import org.bukkit.Material;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import org.bukkit.event.Cancellable;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.entity.*;
import org.bukkit.event.inventory.*;
import org.bukkit.event.player.*;
import org.bukkit.inventory.Inventory;
import org.bukkit.inventory.InventoryHolder;
import org.bukkit.inventory.ItemStack;
import org.bukkit.inventory.meta.ItemMeta;
import org.bukkit.plugin.java.JavaPlugin;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

public class MustikAuth extends JavaPlugin implements Listener {

    private static final int TIMEOUT_SECONDS = 90;
    private static final int MAX_TRIES = 3;

    private enum Stage { CAPTCHA, REGISTER, CONFIRM, LOGIN }

    private static class Session {
        Stage stage;
        String firstPassword;
        int tries;
        boolean busy;
    }

    private static class Captcha implements InventoryHolder {
        Inventory inventory;
        int correctSlot;

        @Override
        public Inventory getInventory() { return inventory; }
    }

    // есть сессия = игрок ещё не вошёл
    private final Map<UUID, Session> sessions = new ConcurrentHashMap<>();
    private final SecureRandom random = new SecureRandom();

    @Override
    public void onEnable() {
        getServer().getPluginManager().registerEvents(this, this);
        Bukkit.getOnlinePlayers().forEach(this::start);
    }

    // ---------- этапы ----------

    private void start(Player p) {
        Session s = new Session();
        s.stage = getConfig().contains(path(p.getName())) ? Stage.LOGIN : Stage.CAPTCHA;
        sessions.put(p.getUniqueId(), s);
        getServer().getScheduler().runTaskLater(this, () -> {
            if (sessions.get(p.getUniqueId()) != s) return;
            if (s.stage == Stage.CAPTCHA) openCaptcha(p);
            else msg(p, "Напиши свой пароль в чат (без /). Его никто не увидит.");
        }, 10L);
        getServer().getScheduler().runTaskLater(this, () -> {
            if (sessions.get(p.getUniqueId()) == s) p.kick(Component.text("Время на вход вышло."));
        }, TIMEOUT_SECONDS * 20L);
    }

    private void openCaptcha(Player p) {
        Material[] types = {Material.DIAMOND, Material.EMERALD, Material.APPLE, Material.BREAD, Material.STICK};
        String[] names = {"АЛМАЗ", "ИЗУМРУД", "ЯБЛОКО", "ХЛЕБ", "ПАЛКУ"};
        int answer = random.nextInt(types.length);

        List<Integer> slots = new ArrayList<>();
        for (int i = 0; i < 27; i++) slots.add(i);
        Collections.shuffle(slots, random);

        Captcha captcha = new Captcha();
        captcha.inventory = Bukkit.createInventory(captcha, 27, Component.text("Нажми на " + names[answer]));
        for (int i = 0; i < types.length; i++) {
            ItemStack item = new ItemStack(types[i]);
            ItemMeta meta = item.getItemMeta();
            meta.displayName(Component.text("?"));
            item.setItemMeta(meta);
            captcha.inventory.setItem(slots.get(i), item);
        }
        captcha.correctSlot = slots.get(answer);
        p.openInventory(captcha.inventory);
    }

    private void handlePassword(Player p, String text) {
        Session s = sessions.get(p.getUniqueId());
        if (s == null || s.busy || s.stage == Stage.CAPTCHA) return;

        if (s.stage == Stage.REGISTER) {
            if (text.length() < 6 || text.length() > 32 || text.contains(" ") || text.startsWith("/")) {
                msg(p, "Пароль: от 6 до 32 символов, без пробелов.");
                return;
            }
            s.firstPassword = text;
            s.stage = Stage.CONFIRM;
            msg(p, "Напиши пароль ещё раз.");
            return;
        }
        if (s.stage == Stage.CONFIRM) {
            if (!text.equals(s.firstPassword)) {
                s.stage = Stage.REGISTER;
                msg(p, "Пароли не совпали. Придумай пароль заново.");
                return;
            }
            s.busy = true;
            byte[] salt = new byte[16];
            random.nextBytes(salt);
            getServer().getScheduler().runTaskAsynchronously(this, () -> {
                String stored = Base64.getEncoder().encodeToString(salt) + ":"
                        + Base64.getEncoder().encodeToString(hash(text, salt));
                getServer().getScheduler().runTask(this, () -> {
                    if (sessions.get(p.getUniqueId()) != s) return;
                    getConfig().set(path(p.getName()), stored);
                    saveConfig();
                    finish(p, "Регистрация прошла успешно!");
                });
            });
            return;
        }

        String stored = getConfig().getString(path(p.getName()));
        if (stored == null) return;
        s.busy = true;
        getServer().getScheduler().runTaskAsynchronously(this, () -> {
            String[] parts = stored.split(":");
            boolean ok = MessageDigest.isEqual(Base64.getDecoder().decode(parts[1]),
                    hash(text, Base64.getDecoder().decode(parts[0])));
            getServer().getScheduler().runTask(this, () -> {
                if (sessions.get(p.getUniqueId()) != s) return;
                s.busy = false;
                if (ok) finish(p, "Ты вошёл. Приятной игры!");
                else if (++s.tries >= MAX_TRIES) p.kick(Component.text("Неверный пароль."));
                else msg(p, "Неверный пароль. Попыток осталось: " + (MAX_TRIES - s.tries));
            });
        });
    }

    private void finish(Player p, String text) {
        sessions.remove(p.getUniqueId());
        msg(p, text);
    }

    private byte[] hash(String password, byte[] salt) {
        try {
            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 120_000, 256);
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private String path(String name) {
        return "accounts." + name.toLowerCase(Locale.ROOT);
    }

    private void msg(CommandSender to, String text) {
        to.sendMessage(Component.text("[Auth] " + text, NamedTextColor.GREEN));
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (args.length != 2 || !args[0].equalsIgnoreCase("reset")
                || !args[1].matches("[A-Za-z0-9_]{1,16}")) return false;
        getConfig().set(path(args[1]), null);
        saveConfig();
        Player online = Bukkit.getPlayerExact(args[1]);
        if (online != null) online.kick(Component.text("Пароль сброшен. Зайди и зарегистрируйся заново."));
        msg(sender, "Пароль игрока " + args[1] + " сброшен.");
        return true;
    }

    // ---------- вход, чат, меню ----------

    @EventHandler
    public void onPreLogin(AsyncPlayerPreLoginEvent e) {
        // чтобы чужой с тем же ником не выкинул игрока
        if (Bukkit.getPlayerExact(e.getName()) != null) {
            e.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER, Component.text("Этот ник уже на сервере."));
        }
    }

    @EventHandler
    public void onJoin(PlayerJoinEvent e) { start(e.getPlayer()); }

    @EventHandler
    public void onQuit(PlayerQuitEvent e) { sessions.remove(e.getPlayer().getUniqueId()); }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onChat(AsyncChatEvent e) {
        Player p = e.getPlayer();
        if (!sessions.containsKey(p.getUniqueId())) return;
        e.setCancelled(true);
        String text = PlainTextComponentSerializer.plainText().serialize(e.originalMessage());
        getServer().getScheduler().runTask(this, () -> handlePassword(p, text));
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onCommandUse(PlayerCommandPreprocessEvent e) {
        if (!sessions.containsKey(e.getPlayer().getUniqueId())) return;
        e.setCancelled(true);
        msg(e.getPlayer(), "Сначала войди. Пароль пиши в чат без /");
    }

    @EventHandler
    public void onClick(InventoryClickEvent e) {
        Player p = (Player) e.getWhoClicked();
        Session s = sessions.get(p.getUniqueId());
        if (s == null) return;
        e.setCancelled(true);
        if (s.stage != Stage.CAPTCHA || !(e.getInventory().getHolder() instanceof Captcha captcha)) return;
        if (e.getClickedInventory() != captcha.inventory || e.getCurrentItem() == null) return;

        boolean right = e.getRawSlot() == captcha.correctSlot;
        if (right) s.stage = Stage.REGISTER;
        getServer().getScheduler().runTask(this, () -> {
            if (sessions.get(p.getUniqueId()) != s) return;
            if (!right) {
                p.kick(Component.text("Проверка на бота не пройдена. Зайди ещё раз."));
                return;
            }
            p.closeInventory();
            msg(p, "Проверка пройдена. Придумай пароль и напиши его в чат (без /).");
        });
    }

    @EventHandler
    public void onClose(InventoryCloseEvent e) {
        if (!(e.getInventory().getHolder() instanceof Captcha)) return;
        Player p = (Player) e.getPlayer();
        Session s = sessions.get(p.getUniqueId());
        if (s == null || s.stage != Stage.CAPTCHA) return;
        getServer().getScheduler().runTaskLater(this, () -> {
            if (p.isOnline() && sessions.get(p.getUniqueId()) == s && s.stage == Stage.CAPTCHA) openCaptcha(p);
        }, 5L);
    }

    // ---------- заморозка до входа ----------

    private void block(Object who, Cancellable e) {
        if (who instanceof Player p && sessions.containsKey(p.getUniqueId())) e.setCancelled(true);
    }

    @EventHandler
    public void onMove(PlayerMoveEvent e) {
        if (!sessions.containsKey(e.getPlayer().getUniqueId())) return;
        Location from = e.getFrom();
        Location to = e.getTo();
        // падать можно, чтобы сервер не кикнул за "полёт"
        if (from.getX() != to.getX() || from.getZ() != to.getZ() || to.getY() > from.getY()) {
            Location back = from.clone();
            back.setYaw(to.getYaw());
            back.setPitch(to.getPitch());
            e.setTo(back);
        }
    }

    @EventHandler public void onInteract(PlayerInteractEvent e) { block(e.getPlayer(), e); }
    @EventHandler public void onInteractEntity(PlayerInteractEntityEvent e) { block(e.getPlayer(), e); }
    @EventHandler public void onInteractAt(PlayerInteractAtEntityEvent e) { block(e.getPlayer(), e); }
    @EventHandler public void onArmorStand(PlayerArmorStandManipulateEvent e) { block(e.getPlayer(), e); }
    @EventHandler public void onDrop(PlayerDropItemEvent e) { block(e.getPlayer(), e); }
    @EventHandler public void onSwap(PlayerSwapHandItemsEvent e) { block(e.getPlayer(), e); }
    @EventHandler public void onBreak(BlockBreakEvent e) { block(e.getPlayer(), e); }
    @EventHandler public void onPlace(BlockPlaceEvent e) { block(e.getPlayer(), e); }
    @EventHandler public void onPickup(EntityPickupItemEvent e) { block(e.getEntity(), e); }
    @EventHandler public void onDrag(InventoryDragEvent e) { block(e.getWhoClicked(), e); }
    @EventHandler public void onTarget(EntityTargetLivingEntityEvent e) { block(e.getTarget(), e); }
    @EventHandler public void onFood(FoodLevelChangeEvent e) { block(e.getEntity(), e); }

    @EventHandler
    public void onDamage(EntityDamageEvent e) {
        block(e.getEntity(), e);
        if (e instanceof EntityDamageByEntityEvent hit) block(hit.getDamager(), e);
    }
}
