import { ethers } from "hardhat";

async function main() {
  // 1. Получаем массив тестовых аккаунтов из нашей локальной ноды
  const [deployer, addr1, addr2, addr3] = await ethers.getSigners();

  console.log("Деплой контракта с аккаунта:", deployer.address);

  // 2. Укажи точное имя твоего смарт-контракта 
  // (замени "VotingSystem", если он называется иначе)
  const ContractFactory = await ethers.getContractFactory("VotingSystem");

  // 3. Деплоим контракт, передавая 3 адреса в конструктор
  console.log("Отправка транзакции...");
  const contract = await ContractFactory.deploy(addr1.address, addr2.address, addr3.address);

  // 4. Ждем, пока транзакция запишется в блокчейн
  await contract.waitForDeployment();

  // 5. Выводим финальный адрес задеплоенного контракта
  const contractAddress = await contract.getAddress();
  console.log("Контракт успешно задеплоен по адресу:", contractAddress);
  
  console.log("Переданные адреса:");
  console.log("- Адрес 1:", addr1.address);
  console.log("- Адрес 2:", addr2.address);
  console.log("- Адрес 3:", addr3.address);
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});