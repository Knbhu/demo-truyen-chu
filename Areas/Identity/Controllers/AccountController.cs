// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.

using System;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using System.Threading.Tasks;
using truyenchu.Areas.Identity.Models.AccountViewModels;
using truyenchu.Data;
using truyenchu.ExtendMethods;
using truyenchu.Models;
using truyenchu.Utilities;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Rendering;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using truyenchu.Areas.Admin.Controllers;

namespace truyenchu.Areas.Identity.Controllers
{
    [Authorize]
    [Area("Identity")]
    [Route("/Account/[action]")]
    public class AccountController : Controller
    {
        private readonly UserManager<AppUser> _userManager;
        private readonly SignInManager<AppUser> _signInManager;
        private readonly ILogger<AccountController> _logger;
        private readonly RoleManager<IdentityRole> _roleManager;
        private readonly AppDbContext _context;

        public AccountController(
            UserManager<AppUser> userManager,
            SignInManager<AppUser> signInManager,
            ILogger<AccountController> logger,
            RoleManager<IdentityRole> roleManager,
            AppDbContext context)
        {
            _userManager = userManager;
            _signInManager = signInManager;
            _logger = logger;
            _roleManager = roleManager;
            _context = context;
        }

        // ============================================================
        // 1. PHẦN ĐĂNG NHẬP (LOGIN)
        // ============================================================

        // GET: /Account/Login
        [HttpGet("/login/")]
        [AllowAnonymous]
        public IActionResult Login(string returnUrl = null)
        {
            ViewData["ReturnUrl"] = returnUrl;
            return View();
        }

        // POST: /Account/Login
        [HttpPost("/login/")]
        [AllowAnonymous]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Login(LoginViewModel model, string returnUrl = null)
        {
            // SỬA QUAN TRỌNG: Mặc định về Trang Chủ (Home) thay vì Admin
            returnUrl ??= Url.Action("Index", "Home", new { area = "" });

            ViewData["ReturnUrl"] = returnUrl;

            if (ModelState.IsValid)
            {
                // Kiểm tra đăng nhập
                var result = await _signInManager.PasswordSignInAsync(model.UserNameOrEmail, model.Password, model.RememberMe, lockoutOnFailure: true);

                if (result.Succeeded)
                {
                    _logger.LogInformation(1, "User logged in.");

                    // --- LOGIC PHÂN LUỒNG ADMIN / USER (Tùy chọn) ---
                    // Nếu muốn Admin tự động vào trang quản trị thì giữ đoạn này, không thì bỏ qua
                    var user = await _userManager.FindByNameAsync(model.UserNameOrEmail);
                    if (user == null) user = await _userManager.FindByEmailAsync(model.UserNameOrEmail);

                    if (user != null)
                    {
                        if (await _userManager.IsInRoleAsync(user, "Admin") || await _userManager.IsInRoleAsync(user, "SuperAdmin"))
                        {
                            return RedirectToAction("Index", "Home", new { area = "Admin" });
                        }
                    }
                    // ------------------------------------------------

                    return LocalRedirect(returnUrl);
                }

                if (result.IsLockedOut)
                {
                    _logger.LogWarning(2, "Tài khoản bị khóa");
                    return View("Lockout");
                }
                else
                {
                    ModelState.AddModelError(string.Empty, "Tài khoản hoặc mật khẩu không đúng.");
                    return View(model);
                }
            }
            return View(model);
        }

        // ============================================================
        // 2. PHẦN ĐĂNG KÝ (REGISTER) - ĐÂY LÀ PHẦN BẠN ĐANG THIẾU
        // ============================================================

        // GET: /register/
        [HttpGet("/register/")]
        [AllowAnonymous]
        public IActionResult Register(string returnUrl = null)
        {
            ViewData["ReturnUrl"] = returnUrl;
            return View();
        }

        // POST: /register/
        [HttpPost("/register/")]
        [AllowAnonymous]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Register(RegisterViewModel model, string returnUrl = null)
        {
            ViewData["ReturnUrl"] = returnUrl;
            // Đăng ký xong thì mặc định về trang chủ
            returnUrl ??= Url.Action("Index", "Home", new { area = "" });

            if (ModelState.IsValid)
            {
                var user = new AppUser { UserName = model.UserName, Email = model.Email };

                // 1. Tạo user mới
                var result = await _userManager.CreateAsync(user, model.Password);

                if (result.Succeeded)
                {
                    _logger.LogInformation("Đã tạo tài khoản mới.");

                    // 2. Gán quyền 'Member' mặc định cho người dùng mới
                    // (Đảm bảo bạn đã chạy SQL tạo Role Member rồi nhé)
                    if (!await _roleManager.RoleExistsAsync("Member"))
                    {
                        await _roleManager.CreateAsync(new IdentityRole("Member"));
                    }
                    await _userManager.AddToRoleAsync(user, "Member");

                    // 3. Đăng nhập luôn sau khi đăng ký
                    await _signInManager.SignInAsync(user, isPersistent: false);

                    return LocalRedirect(returnUrl);
                }

                // Nếu lỗi (trùng tên, pass yếu...) thì hiện ra
                foreach (var error in result.Errors)
                {
                    ModelState.AddModelError(string.Empty, error.Description);
                }
            }

            // Nếu form lỗi thì hiện lại để nhập tiếp
            return View(model);
        }

        // ============================================================
        // 3. PHẦN ĐĂNG XUẤT (LOGOFF)
        // ============================================================

        // POST: /logout/
        [HttpPost("/logout/")]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> LogOff(string returnUrl = null)
        {
            // Đăng xuất xong quay về Trang chủ
            returnUrl ??= Url.Action("Index", "Home", new { area = "" });

            await _signInManager.SignOutAsync();
            _logger.LogInformation("User đăng xuất");

            return LocalRedirect(returnUrl);
        }

        [Route("/khongduoctruycap.html")]
        [AllowAnonymous]
        public IActionResult AccessDenied()
        {
            return View();
        }
    }
}