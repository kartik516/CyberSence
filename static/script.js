async function analyzePassword() {
    let password = document.getElementById("pass").value;

    let res = await fetch("/analyze", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({password})
    });

    let data = await res.json();

    document.getElementById("result").innerText =
        data.strength + " | Crack Time: " + data.time;

    let bar = document.getElementById("fill");

    if (data.strength.includes("Weak")) {
        bar.style.width = "25%";
        bar.style.background = "red";
    } else if (data.strength.includes("Medium")) {
        bar.style.width = "60%";
        bar.style.background = "yellow";
    } else {
        bar.style.width = "100%";
        bar.style.background = "lime";
    }
}

async function generatePassword() {
    let res = await fetch("/generate");
    let data = await res.json();
    document.getElementById("pass").value = data.password;
}